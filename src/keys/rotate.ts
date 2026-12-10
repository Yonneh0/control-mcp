// Key-rotation engine for control-mcp-managed SSH keys (Task 3).
//
// Sequence (rotate -> verify -> commit, with rollback on every failure):
//   1. managed gate   — registry exists AND the host's privateKeyPath sits
//                       inside its keys dir (isManagedKeyPath). Anything else
//                       is permanently out of scope; zero remote ops.
//   2. age gate       — rotateIfNeeded only: skip while the active key is
//                       younger than ROTATE_AFTER_DAYS. rotateForce skips this.
//   3. lock           — <keysDir>\rotate.lock, exclusive create ('wx'), content
//                       = "<pid>@<ISO>@<random6>" for postmortem (the random
//                       tail distinguishes two locks acquired in the same
//                       second; see acquireLock). Stale steal after
//                       LOCK_STALE_MS (10 min) by mtime. Never held across a
//                       yield that isn't part of the rotation itself.
//   4. double-check   — under the lock, re-read the registry and re-apply the
//                       age gate (two-process race: the loser re-checks and
//                       skips instead of rotating twice).
//   5. generate       — fresh ed25519 pair, IN MEMORY ONLY. Nothing touches
//                      disk until the remote side is proven working.
//   6. inject         — appendIfAbsent the public line (idempotent on blob
//                      match). The wire line carries NO comment (state.ts
//                      wire-marker policy: the marker lives in the registry).
//   7. verify         — a REAL fresh ssh2 auth attempt with the new private
//                      key (adapter-injected; production = ssh2 against the
//                      host spec, tests = fake). This is the trust gate: no
//                      local commit happens unless the new key authenticates.
//   8. commit         — write kNNN lineage files -> atomically swap `current`
//                      (same-dir tmp + rename) -> saveRegistry (atomic tmp +
//                      rename inside state.ts). If the registry save fails,
//                      `current` is restored from the previous lineage file
//                      and the whole rotation is treated as failed.
//
// ORPHAN POLICY — on any failure after injection, the just-injected remote
// line is REMOVED via removeExact (preferred over leave-and-purge). Reasoning,
// spelled out because the alternative sounds tempting:
//   * A failed rotation leaves the registry UNTOUCHED, so an orphan wire line
//     would be invisible to the purge lifecycle — purge works from registry
//     lineage. "Leave it, purge will clean it" is therefore a lie: the line
//     would accumulate forever, every failed rotation adding one more valid
//     credential nobody manages. Unbounded.
//   * "Idempotent append means a retry reuses it" does NOT apply here: the
//     engine generates a FRESH key on every attempt (forward secrecy between
//     rotations is a feature), so a retry never reuses the orphan's blob.
//   * Removing restores the remote file to exactly its pre-rotation content.
//     The line was a candidate, never a committed identity.
//   * Residual risk, stated honestly: if removeExact ITSELF fails (channel
//     loss), an orphan line can remain — the outcome carries
//     orphanLineLeft: true and the log says so loudly, so the operator can
//     clean up. That double-failure exposure is strictly smaller than the
//     always-leave guarantee_accumulates.
//   * Local kNNN files are only written AFTER verify succeeds, so pre-commit
//     failures leave no local artifacts at all; commit-phase failures delete
//     what they wrote (best effort) and undo `current`.
//
// Lock staleness and clocks: mtime is written and compared by the SAME local
// clock, so intra-host skew cancels. The lock only misbehaves if several
// machines share one keys directory with skewed clocks — not the topology
// here (keys live under %APPDATA% on the control plane box); documented, not
// denied.
import { randomBytes } from 'node:crypto';
import {
  closeSync,
  mkdirSync,
  openSync,
  readFileSync,
  readdirSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { join } from 'node:path';
import { Client, type ClientChannel } from 'ssh2';
import { expandPath } from '../config/secrets.js';
import { generateManagedKeyPair } from './generate.js';
import { RemoteAuthorizedKeys, type KeyOpRecord, type RemoteExec, type RemoteExecResult } from './remote.js';
import {
  DAY_MS,
  PURGE_AFTER_DAYS,
  ROTATE_AFTER_DAYS,
  activeEntry,
  hostKeysDir,
  isManagedKeyPath,
  keyAgeMs,
  loadRegistry,
  rotateMarker,
  saveRegistry,
  type KeyRegistry,
} from './state.js';

/** A lock older than this (by mtime) is considered abandoned and stolen. */
export const LOCK_STALE_MS = 10 * 60 * 1000;

export interface RotateHostContext {
  /** Registry host id (== keys directory name), e.g. "x1-sshd". */
  hostName: string;
  /** The host's configured privateKeyPath (raw form; expanded internally). */
  privateKeyPath?: string;
  /** Absolute REMOTE path of the authorized_keys file to inject into. */
  remoteAuthKeysPath: string;
  /** Keys root override (defaults to state.ts defaultKeysRoot()). */
  keysRoot?: string;
  /** Injectable clock (epoch ms) — tests pin time here. Defaults to Date.now. */
  now?: () => number;
}

export interface RotationAdapters {
  /** Channel for remote authorized_keys ops (production: ssh exec -> PowerShell). */
  exec: RemoteExec;
  /**
   * Trust gate: a REAL authentication attempt with the candidate private key.
   * Resolve on success; reject on any failure. Nothing commits before this
   * resolves.
   */
  verify(privatePem: string): Promise<void>;
  /** Optional log sink; default writes "control-mcp: key rotation: ..." to console.error. */
  log?(message: string): void;
}

export interface RotateOverrides {
  /** Test seam: replace the registry writer (e.g. to simulate commit failure). */
  saveRegistryFn?: (hostName: string, reg: KeyRegistry, root?: string) => void;
}

export type RotateOutcome =
  // draws = how many generate+verify draws generateManagedKeyPair needed for
  // this pair (1 = clean first draw; bounded by MAX_KEYGEN_ATTEMPTS). A count
  // of draws — not a defect-rate claim; do not compute a probability from it.
  // Second use: if upstream ssh2#1515 ever lands, draws collapsing to 1 across
  // rotations is the measured signal that the defect is gone.
  | { status: 'rotated'; keyId: string; inject: KeyOpRecord; draws: number }
  | { status: 'skipped-young'; keyId: string; ageDays: number }
  | { status: 'skipped-locked'; lockPath: string }
  | { status: 'skipped-unmanaged'; reason: string }
  | {
      status: 'failed';
      phase: 'registry' | 'lock' | 'generate' | 'inject' | 'verify' | 'commit';
      error: string;
      keyId?: string;
      /** True only when a remote line could NOT be cleaned up after a failure. */
      orphanLineLeft?: boolean;
    };

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e));
const baseName = (file: string): string => file.replace(/\.[^.]+$/, '');

/** Default remote authorized_keys path for ps-sshd hosts.
 *  Server-side truth: every connection authenticates against <state_dir>\authorized_keys
 *  (in-tree ps-sshd, src/ps-sshd/src/server.cpp: cmd_serve builds conn->authz_path
 *  from the resolved state dir, and cb_auth_pubkey does the per-attempt hash
 *  lookup via load_authorized_hashes), and the
 *  default state dir is %ProgramData%\ps-sshd (resolve_config in src/ps-sshd/src/config.cpp). Override with
 *  PS_SSHD_STATE_DIR when ps-sshd runs a non-default --state-dir. */
export function psSshdAuthKeysPath(): string {
  const stateDir = process.env.PS_SSHD_STATE_DIR ?? 'C:\\ProgramData\\ps-sshd';
  return join(stateDir, 'authorized_keys');
}

// ---------------------------------------------------------------- lock ----
// Exported so purge.ts shares the SAME per-host lock: rotation and purge are
// mutually exclusive by construction (both take <keysDir>\rotate.lock), which
// is what stops a purge from deleting files a rotation is mid-swap on.
//
// OWNERSHIP (audit cycle 1, F1/S1): the lock file carries an unforgeable
// token (pid@ISO@random); acquireLock() hands it back and releaseLock()
// verifies it before unlinking. A late release by the ORIGINAL holder after a
// stale-steal therefore can never delete the stealer's lock — the old blind
// unlink could, collapsing the mutual exclusion the lock exists to provide.
// Read-compare-unlink is not atomic: a steal landing exactly between our
// compare and our unlink would still be removed — a one-syscall window that
// requires the stale path to fire inside it; the ownership check collapses the
// far more likely failure (late release after a steal) to zero. On mismatch:
// LOUD log + skip, never delete.

interface LockResult {
  acquired: boolean;
  path: string;
  /** Ownership token written into the lock file; pass it back to releaseLock(). */
  token?: string;
  stoleStale?: boolean;
  staleOwner?: string;
}

export function acquireLock(keysDir: string): LockResult {
  const path = join(keysDir, 'rotate.lock');
  const token = `${process.pid}@${new Date().toISOString()}@${randomBytes(6).toString('hex')}`;
  const tryCreate = (): boolean => {
    try {
      const fd = openSync(path, 'wx');
      try {
        writeFileSync(fd, `${token}\n`, 'utf8');
      } finally {
        closeSync(fd);
      }
      return true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
      return false;
    }
  };
  if (tryCreate()) return { acquired: true, path, token };
  // Stale steal: mtime older than LOCK_STALE_MS (same-local-clock comparison,
  // see module header). One steal attempt; if we lose the race, report locked.
  try {
    const st = statSync(path);
    if (Date.now() - st.mtimeMs > LOCK_STALE_MS) {
      let owner = 'unknown';
      try {
        owner = readFileSync(path, 'utf8').trim() || 'unknown';
      } catch {
        /* unreadable: still stealable */
      }
      unlinkSync(path);
      if (tryCreate()) return { acquired: true, path, token, stoleStale: true, staleOwner: owner };
    }
  } catch {
    /* stat/unlink raced with another rotator: fall through to "locked" */
  }
  return { acquired: false, path };
}

export function releaseLock(keysDir: string, token: string): void {
  const path = join(keysDir, 'rotate.lock');
  let current: string;
  try {
    current = readFileSync(path, 'utf8').trim();
  } catch {
    return; // already gone (or never created): nothing to do
  }
  if (current !== token) {
    // The lock changed underneath us (stolen while we were stalled, or never
    // ours). Deleting it now would kill the CURRENT holder's mutual exclusion
    // — exactly the F1 failure mode. Log loudly, keep the file.
    console.error(
      `control-mcp: releaseLock REFUSED for ${path}: token mismatch (current holder: ${current}); ` +
        `the lock was re-acquired by someone else — not deleting it`,
    );
    return;
  }
  try {
    unlinkSync(path);
  } catch {
    /* gone between read and unlink: another actor already released it */
  }
}

// ------------------------------------------------------------- helpers ----

/** Next lineage id by scanning the directory (k###, zero-padded >= 3).
 *  Max-scan (not count) so leftovers from failed attempts never collide. */
function nextKeyId(keysDir: string): string {
  let max = 0;
  let names: string[] = [];
  try {
    names = readdirSync(keysDir);
  } catch {
    names = [];
  }
  for (const n of names) {
    const m = /^k(\d+)\.ed25519$/.exec(n);
    if (m) max = Math.max(max, parseInt(m[1], 10));
  }
  return `k${String(max + 1).padStart(3, '0')}`;
}

function cleanupFiles(paths: string[]): void {
  for (const p of paths) {
    try {
      unlinkSync(p);
    } catch {
      /* best effort */
    }
  }
}

/** Rollback helper: remove the injected line; returns true when it MIGHT remain. */
async function bestEffortRemove(
  remote: RemoteAuthorizedKeys,
  blob: string,
  log: (m: string) => void,
): Promise<boolean /* orphanPossible */> {
  try {
    const rec = await remote.removeExact(blob, 'rotation rollback: verify/commit failed');
    if (rec.status === 'ok') return false;
    if (rec.status === 'refused' && (rec.reason === 'no-match' || rec.reason === 'file-missing')) {
      // The line is demonstrably not present — nothing orphaned.
      return false;
    }
    log(`rollback removeExact returned ${rec.status}${rec.reason ? ` (${rec.reason})` : ''} — an authorized line for the aborted key may remain (orphan)`);
    return true;
  } catch (e) {
    log(`rollback removeExact threw (${msg(e)}) — an authorized line for the aborted key may remain (orphan)`);
    return true;
  }
}

// --------------------------------------------------------------- engine ----

/**
 * Rotate when the active managed key is at least ROTATE_AFTER_DAYS old.
 * Never throws: every failure mode returns a structured outcome. Safe to
 * call on every connection attempt.
 */
export function rotateIfNeeded(
  ctx: RotateHostContext,
  adapters: RotationAdapters,
  overrides: RotateOverrides = {},
): Promise<RotateOutcome> {
  return rotate(ctx, adapters, false, overrides);
}

/** Rotate unconditionally (still gated on "managed", still locked). Never throws. */
export function rotateForce(
  ctx: RotateHostContext,
  adapters: RotationAdapters,
  overrides: RotateOverrides = {},
): Promise<RotateOutcome> {
  return rotate(ctx, adapters, true, overrides);
}

async function rotate(
  ctx: RotateHostContext,
  adapters: RotationAdapters,
  force: boolean,
  overrides: RotateOverrides,
): Promise<RotateOutcome> {
  const now = ctx.now ?? (() => Date.now());
  const root = ctx.keysRoot;
  const log =
    adapters.log ??
    ((m: string) => {
      console.error(`control-mcp: key rotation: ${m}`);
    });
  const keysDir = hostKeysDir(ctx.hostName, root);
  const save = overrides.saveRegistryFn ?? saveRegistry;

  // -- 1. managed gate (defense in depth; callers should gate too) ---------
  let reg: KeyRegistry | null;
  try {
    reg = loadRegistry(ctx.hostName, root);
  } catch (e) {
    return { status: 'failed', phase: 'registry', error: msg(e) };
  }
  if (!reg) return { status: 'skipped-unmanaged', reason: 'no key registry for this host' };
  if (!ctx.privateKeyPath) return { status: 'skipped-unmanaged', reason: 'host has no privateKeyPath configured' };
  if (!isManagedKeyPath(ctx.hostName, expandPath(ctx.privateKeyPath), root)) {
    return { status: 'skipped-unmanaged', reason: 'privateKeyPath is not inside the host keys dir' };
  }

  // -- 2. cheap age check BEFORE taking the lock ----------------------------
  const preActive = activeEntry(reg);
  if (!force) {
    if (!preActive) return { status: 'skipped-unmanaged', reason: 'registry has no active entry' };
    const age = keyAgeMs(preActive, now());
    if (age < ROTATE_AFTER_DAYS * DAY_MS) {
      return { status: 'skipped-young', keyId: baseName(preActive.file), ageDays: Math.floor(age / DAY_MS) };
    }
  }

  // -- 3. lock --------------------------------------------------------------
  try {
    mkdirSync(keysDir, { recursive: true });
  } catch (e) {
    return { status: 'failed', phase: 'lock', error: msg(e) };
  }
  let lock: LockResult;
  try {
    lock = acquireLock(keysDir);
  } catch (e) {
    return { status: 'failed', phase: 'lock', error: msg(e) };
  }
  if (!lock.acquired) return { status: 'skipped-locked', lockPath: lock.path };
  if (lock.stoleStale) log(`stale rotate.lock stolen (owner was: ${lock.staleOwner})`);

  try {
    // -- 4. double-check under the lock ------------------------------------
    let reg2: KeyRegistry | null;
    try {
      reg2 = loadRegistry(ctx.hostName, root);
    } catch (e) {
      return { status: 'failed', phase: 'registry', error: msg(e) };
    }
    if (!reg2) return { status: 'skipped-unmanaged', reason: 'registry disappeared under lock' };
    const active2 = activeEntry(reg2);
    if (!force) {
      if (!active2) return { status: 'skipped-unmanaged', reason: 'no active entry under lock' };
      const age = keyAgeMs(active2, now());
      if (age < ROTATE_AFTER_DAYS * DAY_MS) {
        return { status: 'skipped-young', keyId: baseName(active2.file), ageDays: Math.floor(age / DAY_MS) };
      }
    }

    // -- 4b. snapshot previous active key material BEFORE any mutation ------
    // (G0/QW-01): capture `prevPrivate` up front so the commit phase can always
    // restore `current` if a later step fails. If the active key exists but its
    // file is unreadable, refuse the rotation before touching anything — we
    // could not guarantee rollback otherwise. A first rotation has no prior
    // active key, so prevPrivate stays null and there is nothing to restore.
    let prevPrivate: string | null = null;
    if (active2) {
      try {
        prevPrivate = readFileSync(join(keysDir, active2.file), 'utf8');
      } catch (e) {
        return {
          status: 'failed',
          phase: 'commit',
          error: `previous active key file "${active2.file}" unreadable — cannot guarantee rollback of \`current\`: ${msg(e)}`,
        };
      }
    }

    // -- 5. generate (memory only) ------------------------------------------
    const keyId = nextKeyId(keysDir);
    const privFile = join(keysDir, `${keyId}.ed25519`);
    const pubFile = join(keysDir, `${keyId}.ed25519.pub`);
    const currentFile = join(keysDir, 'current');
    let pair: ReturnType<typeof generateManagedKeyPair>;
    try {
      pair = generateManagedKeyPair();
    } catch (e) {
      return { status: 'failed', phase: 'generate', error: msg(e), keyId };
    }

    // -- 6. inject (idempotent; wire line carries no comment) ---------------
    const remote = new RemoteAuthorizedKeys(adapters.exec, ctx.remoteAuthKeysPath);
    let inject: KeyOpRecord;
    try {
      inject = await remote.appendIfAbsent(pair.publicBody);
    } catch (e) {
      return { status: 'failed', phase: 'inject', error: msg(e), keyId };
    }
    if (inject.status !== 'ok') {
      // 'refused' means nothing was written; 'error' could theoretically be
      // mid-write. Best-effort remove covers both; refusal outcomes below
      // make removal a no-op (no-match / file-missing).
      const orphan = await bestEffortRemove(remote, pair.pubBlob, log);
      return {
        status: 'failed',
        phase: 'inject',
        error: `append returned ${inject.status}${inject.reason ? ` (${inject.reason})` : ''}`,
        keyId,
        ...(orphan ? { orphanLineLeft: true } : {}),
      };
    }

    // -- 7. verify: real auth attempt with the NEW key, before any commit ---
    try {
      await adapters.verify(pair.privatePem);
    } catch (e) {
      const orphan = await bestEffortRemove(remote, pair.pubBlob, log);
      return {
        status: 'failed',
        phase: 'verify',
        error: msg(e),
        keyId,
        ...(orphan ? { orphanLineLeft: true } : {}),
      };
    }

    // -- 8. commit -----------------------------------------------------------
    // 8a. lineage files (first disk writes of this rotation)
    try {
      writeFileSync(privFile, pair.privatePem, 'utf8');
      writeFileSync(pubFile, `${pair.publicBody}\n`, 'utf8');
    } catch (e) {
      cleanupFiles([privFile, pubFile]);
      const orphan = await bestEffortRemove(remote, pair.pubBlob, log);
      return {
        status: 'failed',
        phase: 'commit',
        error: msg(e),
        keyId,
        ...(orphan ? { orphanLineLeft: true } : {}),
      };
    }
    // 8b. swap `current` (same-dir tmp + rename = atomic on NTFS). `prevPrivate`
    //     was snapshotted in step 4b (before any mutation), so a registry-save
    //     failure below can always restore the previous key here.
    const tmpCurrent = `${currentFile}.ctl-${process.pid}-${now()}`;
    try {
      writeFileSync(tmpCurrent, pair.privatePem, 'utf8');
      renameSync(tmpCurrent, currentFile);
    } catch (e) {
      try {
        unlinkSync(tmpCurrent);
      } catch {
        /* best effort */
      }
      cleanupFiles([privFile, pubFile]);
      const orphan = await bestEffortRemove(remote, pair.pubBlob, log);
      return {
        status: 'failed',
        phase: 'commit',
        error: `current swap: ${msg(e)}`,
        keyId,
        ...(orphan ? { orphanLineLeft: true } : {}),
      };
    }
    // 8c. registry commit (atomic tmp+rename inside saveRegistry: it either
    //     fully lands or leaves the old registry in place).
    const ts = now();
    const nextReg: KeyRegistry = {
      version: 1,
      host: reg2.host,
      active: keyId,
      lineage: [
        ...reg2.lineage.map((e) =>
          active2 && e.file === active2.file
            ? { ...e, status: 'retired' as const, retiredAt: ts, purgeAt: ts + PURGE_AFTER_DAYS * DAY_MS }
            : e,
        ),
        {
          file: `${keyId}.ed25519`,
          pubBlob: pair.pubBlob,
          comment: rotateMarker(ctx.hostName),
          createdAt: new Date(ts).toISOString(),
          status: 'active' as const,
        },
      ],
    };
    try {
      save(ctx.hostName, nextReg, root);
    } catch (e) {
      // Registry did not land (atomic). Restore `current`, delete the new
      // lineage files, and roll the remote line back.
      if (prevPrivate !== null) {
        try {
          writeFileSync(tmpCurrent, prevPrivate, 'utf8');
          renameSync(tmpCurrent, currentFile);
        } catch (restoreErr) {
          log(`FAILED to restore \`current\` after registry-save error: ${msg(restoreErr)}`);
        }
      }
      cleanupFiles([privFile, pubFile]);
      const orphan = await bestEffortRemove(remote, pair.pubBlob, log);
      return {
        status: 'failed',
        phase: 'commit',
        error: `registry save: ${msg(e)}`,
        keyId,
        ...(orphan ? { orphanLineLeft: true } : {}),
      };
    }
    return { status: 'rotated', keyId, inject, draws: pair.attempts };
  } finally {
    releaseLock(keysDir, lock.token ?? '');
  }
}

// ------------------------------------------------- production adapters ----

export interface SshAdapterOptions {
  address: string;
  port?: number;
  username: string;
  /** Current (pre-rotation) private key for the injection channel. */
  privateKeyPath: string;
  readyTimeoutMs?: number;
  execTimeoutMs?: number;
}

/**
 * Production RotationAdapters over ssh2:
 *  - exec: a ONE-SHOT client (deliberately NOT the transport's pooled
 *    connection — the pool path is what triggers rotation, so reusing it
 *    would recurse). Runs the PowerShell command with the current key.
 *  - verify: a fresh client authenticating with the CANDIDATE key material.
 */
export function createSshAdapters(opts: SshAdapterOptions): RotationAdapters {
  const readyTimeoutMs = opts.readyTimeoutMs ?? 15000;
  const execTimeoutMs = opts.execTimeoutMs ?? 60000;
  return {
    exec: {
      exec: (command: string): Promise<RemoteExecResult> =>
        oneShotExec(opts, command, execTimeoutMs, readyTimeoutMs),
    },
    verify: (privatePem: string): Promise<void> => verifyWithKey(opts, privatePem, readyTimeoutMs),
  };
}

async function oneShotExec(
  opts: SshAdapterOptions,
  command: string,
  execTimeoutMs: number,
  // F22: the caller's effective ready timeout — oneShotExec used to hardcode
  // 15000 here, silently ignoring opts.readyTimeoutMs (verify already honors
  // it). Plumbed through so both adapters share one source of truth.
  readyTimeoutMs: number,
): Promise<RemoteExecResult> {
  let key: Buffer;
  try {
    key = readFileSync(expandPath(opts.privateKeyPath));
  } catch (e) {
    return { exit: null, stdout: '', stderr: `cannot read private key: ${msg(e)}` };
  }
  const client = new Client();
  return new Promise<RemoteExecResult>((resolve) => {
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const out: Buffer[] = [];
    const err: Buffer[] = [];
    let exitCode: number | null = null;
    const finish = (r: RemoteExecResult): void => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try {
        client.end();
      } catch {
        /* already gone */
      }
      try {
        client.destroy();
      } catch {
        /* already gone */
      }
      resolve(r);
    };
    timer = setTimeout(() => {
      try {
        client.destroy();
      } catch {
        /* ignore */
      }
      finish({
        exit: null,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: 'rotation exec timed out (client destroyed)',
      });
    }, execTimeoutMs);
    client.on('error', (e: Error) => {
      finish({
        exit: null,
        stdout: Buffer.concat(out).toString('utf8'),
        stderr: `${Buffer.concat(err).toString('utf8')}${e.message}`.trim(),
      });
    });
    client.once('ready', () => {
      client.exec(command, (execErr, channel: ClientChannel) => {
        if (execErr) {
          finish({ exit: null, stdout: '', stderr: execErr.message });
          return;
        }
        channel.on('data', (d: Buffer) => out.push(d));
        channel.stderr.on('data', (d: Buffer) => err.push(d));
        channel.on('exit', (code?: number | null) => {
          exitCode = code ?? null;
        });
        channel.on('close', () => {
          finish({
            exit: exitCode,
            stdout: Buffer.concat(out).toString('utf8'),
            stderr: Buffer.concat(err).toString('utf8'),
          });
        });
      });
    });
    client.connect({
      host: opts.address,
      port: opts.port ?? 22,
      username: opts.username,
      privateKey: key,
      readyTimeout: readyTimeoutMs,
    });
  });
}

function verifyWithKey(opts: SshAdapterOptions, privatePem: string, readyTimeoutMs: number): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    const client = new Client();
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        client.destroy();
      } catch {
        /* ignore */
      }
      reject(new Error(`verify timed out after ~${readyTimeoutMs}ms`));
    }, readyTimeoutMs + 2000);
    client.once('ready', () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        client.end();
      } catch {
        /* ignore */
      }
      try {
        client.destroy();
      } catch {
        /* ignore */
      }
      resolve();
    });
    client.once('error', (e: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        client.destroy();
      } catch {
        /* ignore */
      }
      reject(e);
    });
    client.connect({
      host: opts.address,
      port: opts.port ?? 22,
      username: opts.username,
      privateKey: Buffer.from(privatePem, 'utf8'),
      readyTimeout: readyTimeoutMs,
    });
  });
}

// Re-export for callers that only have a RemoteExec and want the sentinel type.
export type { RemoteExecResult };