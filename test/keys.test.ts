// keys.test.ts — the managed-SSH-key subsystem's one test file: registry
// persistence, the rotate lock (two-process steal/late-release race), purge
// (due and immediate), remote authorized_keys handling, rotation (force and
// age-gated, plus the live-sshd ready-timeout driver test), the key_rotate
// tool surface, and the keyPurgeResult honesty pin. Merged from keys-state /
// keys-lock / keys-purge / key-purge-result / keys-remote / keys-rotate /
// keys-rotate-readytimeout / tools-key-rotate; every case title preserved
// verbatim. Duplicate constants (REMOTE_PATH, NOW — identical literals) are
// defined once in the keys-purge block; the rotate suite's FakeExec is renamed
// FakeExecRotate (its remove semantics differ from keys-purge's); the three
// per-suite `dir` variables are renamed rotateDir / toolDir where they would
// collide; tools-key-rotate's env-touching hooks were moved inside its describe
// so in the merged file they wrap only that suite (the same per-test scope they
// had in their own file).
import { describe, it, expect, beforeEach, afterEach, afterAll, beforeAll } from 'vitest';
import { execFileSync, spawn } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, type AddressInfo, type Server } from 'node:net';
import { fileURLToPath } from 'node:url';
import {
  LOCK_STALE_MS,
  acquireLock,
  createSshAdapters,
  releaseLock,
  rotateForce,
  rotateIfNeeded,
  type RotationAdapters,
} from '../src/keys/rotate.js';
import {
  DAY_MS,
  PURGE_AFTER_DAYS,
  ROTATE_AFTER_DAYS,
  activeEntry,
  hostKeysDir,
  isManagedKeyPath,
  isRotationManaged,
  keyAgeMs,
  loadRegistry,
  registryPath,
  rotateMarker,
  saveRegistry,
  type KeyLineageEntry,
  type KeyRegistry,
} from '../src/keys/state.js';
import {
  AUTHZ_RESULT_PREFIX,
  RemoteAuthorizedKeys,
  blobOfAuthorizedLine,
  buildCommand,
  type RemoteExec,
  type RemoteExecResult,
} from '../src/keys/remote.js';
import { purgeDue, purgeForce, type PurgeHostContext, type PurgeOutcome } from '../src/keys/purge.js';
import { keyPurgeResult, registerTools } from '../src/tools/registry.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { SshTransport } from '../src/transports/ssh.js';

function makeRegistry(overrides: Partial<KeyRegistry> = {}): KeyRegistry {
  return {
    version: 1,
    host: 'testbox',
    active: 'k001',
    lineage: [
      {
        file: 'k001.ed25519',
        pubBlob: 'AAAAC3NzaC1lZDI1NTE5AAAAIC+6WyyiRbYS71NQHRn3bKsF3QycpiKlgQuUbSKtWA7C',
        comment: 'control-mcp-rotate@testbox',
        createdAt: '2026-12-10T03:31:16-05:00',
        status: 'active',
      },
    ],
    ...overrides,
  };
}

describe('key registry persistence', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'control-mcp-keys-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('round-trips a registry through save/load', () => {
    const reg = makeRegistry();
    saveRegistry('testbox', reg, root);
    const loaded = loadRegistry('testbox', root);
    expect(loaded).toEqual(reg);
    // The file is real, at the expected path, and human-readable JSON.
    expect(existsSync(registryPath('testbox', root))).toBe(true);
    const raw = JSON.parse(readFileSync(registryPath('testbox', root), 'utf8')) as KeyRegistry;
    expect(raw.version).toBe(1);
    expect(raw.host).toBe('testbox');
    expect(raw.lineage[0].pubBlob).toBe(reg.lineage[0].pubBlob);
  });

  it('returns null when no registry exists yet', () => {
    expect(loadRegistry('never-saved', root)).toBeNull();
  });

  it('leaves no tmp files behind after save', () => {
    saveRegistry('testbox', makeRegistry(), root);
    const stray = readdirSync(hostKeysDir('testbox', root)).filter((f) => f.includes('.tmp-'));
    expect(stray).toEqual([]);
  });

  it('refuses malformed registries instead of guessing', () => {
    const dir = hostKeysDir('testbox', root);
    const write = (body: string): void => {
      rmSync(join(dir, 'registry.json'), { force: true });
      saveRegistry('testbox', makeRegistry(), root);
      writeFileSync(registryPath('testbox', root), body, 'utf8');
      loadRegistry('testbox', root); // the load must reject, not silently pass
    };
    expect(() => write('{ not json')).toThrow(/not valid JSON/);
    expect(() => write(JSON.stringify({ host: 'testbox', active: 'k001', lineage: [] }))).toThrow(/malformed/);
    expect(() =>
      write(
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [{ file: 'k001', pubBlob: 'x', comment: 'c', createdAt: 'not-a-date', status: 'active' }],
        }),
      ),
    ).toThrow(/non-ISO createdAt/);
    expect(() =>
      write(
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [{ file: 'k001', pubBlob: 'x', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'zombie' }],
        }),
      ),
    ).toThrow(/malformed/);
    expect(() =>
      write(
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [
            { file: 'k001', pubBlob: 'x', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'active' },
            { file: 'k001', pubBlob: 'y', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'retired' },
          ],
        }),
      ),
    ).toThrow(/duplicate lineage file/);
  });

  it('rejects a hand-edited non-numeric lifecycle timestamp instead of letting a key linger (KEYS-2)', () => {
    const write = (entry: Record<string, unknown>): void => {
      saveRegistry('testbox', makeRegistry(), root);
      writeFileSync(
        registryPath('testbox', root),
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [{ file: 'k001.ed25519', pubBlob: 'x', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'retired', ...entry }],
        }),
        'utf8',
      );
    };
    // The lifecycle timestamps are epoch-ms numbers; an unparseable one used
    // to load and never compare, so a due key lingered silently. Present
    // must mean a finite number.
    expect(() => { write({ purgeAt: 'soon' }); loadRegistry('testbox', root); }).toThrow(/non-numeric purgeAt/);
    expect(() => { write({ retiredAt: 'someday' }); loadRegistry('testbox', root); }).toThrow(/non-numeric retiredAt/);
    expect(() => { write({ purgedAt: 'not-a-date' }); loadRegistry('testbox', root); }).toThrow(/non-numeric purgedAt/);
    // Null is present-but-invalid: fail toward refusal, not toward silence.
    expect(() => { write({ purgeAt: null }); loadRegistry('testbox', root); }).toThrow(/non-numeric purgeAt/);
    // A finite epoch-ms number still loads (no over-refusal).
    write({ purgeAt: 1750000000000, retiredAt: 1746000000000 });
    const loaded = loadRegistry('testbox', root);
    expect(loaded?.lineage[0].purgeAt).toBe(1750000000000);
  });

  it('activeEntry resolves the active lineage entry (and null when it is gone)', () => {
    const reg = makeRegistry();
    expect(activeEntry(reg)?.file).toBe('k001.ed25519');
    reg.active = 'k999';
    expect(activeEntry(reg)).toBeNull();
  });
});

describe('isManagedKeyPath', () => {
  const root = 'R:/ctl/keys';
  const hostDir = join(root, 'testbox');

  it('accepts paths strictly inside the host keys dir', () => {
    expect(isManagedKeyPath('testbox', join(hostDir, 'k001.ed25519'), root)).toBe(true);
    expect(isManagedKeyPath('testbox', join(hostDir, 'sub', 'k001'), root)).toBe(true);
  });

  it('rejects the dir itself, sibling hosts, outside paths, and .. escapes', () => {
    expect(isManagedKeyPath('testbox', hostDir, root)).toBe(false);
    expect(isManagedKeyPath('testbox', join(root, 'other', 'k001'), root)).toBe(false);
    expect(isManagedKeyPath('testbox', 'C:/Windows/System32/config', root)).toBe(false);
    const escape = `${hostDir}${'\\'}..${'\\'}..${'\\'}Windows${'\\'}System32`;
    expect(isManagedKeyPath('testbox', escape, root)).toBe(false);
    const inDirEscape = `${hostDir}${'\\'}k001${'\\'}..${'\\'}..${'\\'}..${'\\'}elsewhere`;
    expect(isManagedKeyPath('testbox', inDirEscape, root)).toBe(false);
  });

  it('case-folds on Windows (path casing cannot escape the check)', () => {
    if (process.platform !== 'win32') {
      // posix paths are case-sensitive; a differently-cased path is simply not
      // the same path there.
      expect(isManagedKeyPath('testbox', 'R:/CTL/KEYS/TESTBOX/K001.ED25519', 'R:/ctl/keys')).toBe(false);
      return;
    }
    // join() yields backslashes on win32, matching what expandPath/resolve produce.
    expect(isManagedKeyPath('testbox', 'R:\\CTL\\KEYS\\TESTBOX\\K001.ED25519', 'R:/ctl/keys')).toBe(true);
    expect(isManagedKeyPath('testbox', 'r:\\ctl\\keys\\testbox\\k001.ed25519', 'R:/ctl/keys')).toBe(true);
  });
});

describe('isRotationManaged', () => {
  const root = join(tmpdir(), 'ctl-managed-root');

  it('is true only for a privateKeyPath inside the host keys dir', () => {
    const inside = join(root, 'testbox', 'current');
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u', privateKeyPath: inside } }, root)).toBe(true);
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u', privateKeyPath: join(root, 'other', 'current') } }, root)).toBe(false);
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u', privateKeyPath: '~/.ssh/id_ed25519' } }, root)).toBe(false);
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u' } }, root)).toBe(false);
  });
});

describe('keyAgeMs / rotateMarker', () => {
  it('computes age from the ISO createdAt and clamps future dates to 0', () => {
    const now = Date.parse('2026-12-17T00:00:00Z');
    const old = keyAgeMs({ createdAt: '2026-12-10T00:00:00Z' }, now);
    expect(old).toBe(7 * DAY_MS);
    expect(keyAgeMs({ createdAt: '2027-01-01T00:00:00Z' }, now)).toBe(0);
    expect(() => keyAgeMs({ createdAt: 'garbage' }, now)).toThrow(/ISO 8601/);
  });

  it('formats the rotation marker per host', () => {
    expect(rotateMarker('x1-sshd')).toBe('control-mcp-rotate@x1-sshd');
  });
});


// S1/F1 regression (audit cycle 1): a late release by the ORIGINAL lock holder
// — after its lock was stolen as stale — must never delete the stealer's lock.
// Two-process shape: a real child process holds the lock file (its pid is in
// the content, as acquireLock writes it), the test forces the mtime stale and
// steals, then replays the original holder's late release with the child's
// token. Pre-fix, releaseLock() unlinked blind and the steal-kill succeeded.

const dirs: string[] = [];
const children: Array<ReturnType<typeof spawn>> = [];
afterAll(() => {
  for (const c of children) {
    try {
      c.kill();
    } catch {
      /* already gone */
    }
  }
  for (const d of dirs) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      /* already gone */
    }
  }
});

function makeKeysDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'cmcp-lock-'));
  dirs.push(d);
  return d;
}

describe('rotate.lock ownership (S1/F1)', () => {
  it('stale-steal + ORIGINAL holder late release keeps the stealer lock', async () => {
    const dir = makeKeysDir();
    const lockPath = join(dir, 'rotate.lock');
    // Child: takes the lock file with 'wx' (same protocol as acquireLock) and
    // stays alive as the visible holder until the test kills it.
    const childScript = join(dir, 'holder.cjs');
    writeFileSync(
      childScript,
      [
        "const fs = require('fs');",
        "const token = process.pid + '@' + new Date().toISOString() + '@childrand';",
        "fs.writeFileSync(process.argv[2], token + '\\n', { flag: 'wx' });",
        "console.log('READY ' + token);",
        'setInterval(() => {}, 1000);',
      ].join('\n'),
    );
    const child = spawn(process.execPath, [childScript, lockPath], {
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    children.push(child);
    const childToken = await new Promise<string>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('lock-holding child never became ready')), 10_000);
      child.stdout!.on('data', (d: Buffer) => {
        const m = /READY (\S+)/.exec(d.toString());
        if (m) {
          clearTimeout(t);
          resolve(m[1]);
        }
      });
      child.on('error', reject);
    });
    expect(existsSync(lockPath)).toBe(true);

    // A fresh lock cannot be stolen.
    expect(acquireLock(dir).acquired).toBe(false);

    // Force the holder's lock to look abandoned, then steal it (this process
    // plays the "second rotator" of the race).
    const stale = new Date(Date.now() - LOCK_STALE_MS - 60_000);
    utimesSync(lockPath, stale, stale);
    const steal = acquireLock(dir);
    expect(steal.acquired).toBe(true);
    expect(steal.stoleStale).toBe(true);
    // The token the stealer holds: from the API once S1 lands, else read from
    // the file — so the decisive assertion below runs (and fails) pre-fix too.
    const stealerToken = steal.token ?? readFileSync(lockPath, 'utf8').trim();
    expect(stealerToken).toBeTruthy();

    // THE FIX UNDER TEST: the original holder wakes up late and releases with
    // its own (now wrong) token — it must NOT delete the stealer's lock.
    // Pre-fix this is the steal-kill: releaseLock() unlinked blind.
    releaseLock(dir, childToken);
    expect(existsSync(lockPath)).toBe(true);
    expect(readFileSync(lockPath, 'utf8').trim()).toBe(stealerToken);

    // A bogus token is refused just as loudly.
    releaseLock(dir, 'not-my-token');
    expect(existsSync(lockPath)).toBe(true);

    // The stealer's own release works.
    releaseLock(dir, stealerToken);
    expect(existsSync(lockPath)).toBe(false);

    // Releasing when no lock exists is a no-op, not a throw.
    releaseLock(dir, stealerToken);
  });

  it('acquire/release happy path round-trips the token', () => {
    const dir = makeKeysDir();
    const a = acquireLock(dir);
    expect(a.acquired).toBe(true);
    expect(a.token).toBeTruthy();
    expect(existsSync(a.path)).toBe(true);
    releaseLock(dir, a.token!);
    expect(existsSync(a.path)).toBe(false);
  });
});


const REMOTE_PATH = 'C:\\fake-remote\\authorized_keys';
const NOW = Date.parse('2026-06-15T12:00:00Z');
const B1 = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'; // due retired
const B2 = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'; // active
const B3 = 'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC'; // future retired

/** In-memory executor mirroring src/keys/remote.ts semantics ( same fake as
 *  the rotate suite, plus an 'error-status' remove mode). */
class FakeExec {
  files = new Map<string, string>();
  calls: string[] = [];
  writes = 0;
  removeMode: 'run' | 'throw' | 'error-status' = 'run';

  async exec(command: string): Promise<RemoteExecResult> {
    this.calls.push(command);
    const op = /\$op='(\w+)'/.exec(command)?.[1];
    const payloads = [...command.matchAll(/FromBase64String\('([^']*)'\)/g)].map((m) =>
      Buffer.from(m[1], 'base64').toString('utf8'),
    );
    if (!op || payloads.length !== 2) throw new Error(`fake: unparseable command (op=${op})`);
    const [payload, path] = payloads;
    if (op === 'remove' && this.removeMode === 'throw') throw new Error('channel died');
    const raw = this.files.get(path);
    const mk = (body: Record<string, unknown>): RemoteExecResult => ({
      exit: 0,
      stdout: `${AUTHZ_RESULT_PREFIX}${JSON.stringify(body)}\n`,
      stderr: '',
    });
    if (raw === undefined) {
      return mk({ status: 'refused', reason: 'file-missing', linesBefore: 0, linesAfter: 0, matched: 0, verified: false });
    }
    const wasTrailing = raw.endsWith('\n');
    let lines = raw === '' ? [] : raw.split(/\r?\n/);
    if (wasTrailing && lines.length > 1) lines = lines.slice(0, -1);
    if (op === 'read') {
      return mk({ status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: 0, verified: true, lines });
    }
    if (op === 'remove') {
      if (this.removeMode === 'error-status') {
        return { exit: 1, stdout: '', stderr: 'simulated PS failure' };
      }
      const keep: string[] = [];
      let rem = 0;
      for (const l of lines) {
        if (/^\s*\S+\s+(\S+)/.exec(l)?.[1] === payload) rem++;
        else keep.push(l);
      }
      if (rem === 0) {
        return mk({ status: 'refused', reason: 'no-match', linesBefore: lines.length, linesAfter: lines.length, matched: 0, verified: false });
      }
      this.files.set(path, keep.join('\n') + (wasTrailing && keep.length > 0 ? '\n' : ''));
      this.writes++;
      return mk({ status: 'ok', reason: '', linesBefore: lines.length, linesAfter: keep.length, matched: rem, verified: true });
    }
    throw new Error(`fake: unexpected op ${op} in purge tests`);
  }
}

function entry(file: string, blob: string, status: KeyLineageEntry['status'], extra: Partial<KeyLineageEntry> = {}): KeyLineageEntry {
  return { file, pubBlob: blob, comment: `control-mcp@test-${file}`, createdAt: new Date(NOW - 40 * DAY_MS).toISOString(), status, ...extra };
}

let dir: string | undefined;

function baseSetup(reg: KeyRegistry): { root: string; keysDir: string; remote: FakeExec; ctx: PurgeHostContext } {
  dir = mkdtempSync(join(tmpdir(), 'ctl-purge-'));
  const root = dir;
  const keysDir = join(root, 'host1');
  mkdirSync(keysDir, { recursive: true });
  saveRegistry('host1', reg, root);
  for (const e of reg.lineage) {
    writeFileSync(join(keysDir, e.file), `PEM-OF-${e.file}`, 'utf8');
    writeFileSync(join(keysDir, `${e.file}.pub`), `ssh-ed25519 ${e.pubBlob}\n`, 'utf8');
  }
  // `current` mirrors the active key's material (as rotation leaves it).
  const activeFile = reg.lineage.find((e) => e.file === reg.active);
  if (activeFile) writeFileSync(join(keysDir, 'current'), `PEM-OF-${activeFile.file}`, 'utf8');
  const remote = new FakeExec();
  remote.files.set(REMOTE_PATH, reg.lineage.map((e) => `ssh-ed25519 ${e.pubBlob} comment-${e.file}`).join('\n') + '\n');
  const ctx: PurgeHostContext = {
    hostName: 'host1',
    remoteAuthKeysPath: REMOTE_PATH,
    keysRoot: root,
    now: () => NOW,
  };
  return { root, keysDir, remote, ctx };
}

function standardRegistry(): KeyRegistry {
  return {
    version: 1,
    host: 'host1',
    active: 'k002.ed25519',
    lineage: [
      entry('k001.ed25519', B1, 'retired', { retiredAt: NOW - 10 * DAY_MS, purgeAt: NOW - 1 * DAY_MS }), // DUE
      entry('k002.ed25519', B2, 'active'),
      entry('k003.ed25519', B3, 'retired', { retiredAt: NOW - 1 * DAY_MS, purgeAt: NOW + 10 * DAY_MS }), // not due
    ],
  };
}

afterEach(() => {
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
});

describe('purgeDue', () => {
  it('purges only the due retired entry: remote line, local files, registry row', async () => {
    const s = baseSetup(standardRegistry());
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('purged');
    if (outcome.status !== 'purged') return;
    expect(outcome.entries).toEqual([{ file: 'k001.ed25519', result: 'purged' }]);

    // Remote: only the k001 line is gone; k002/k003 lines survive.
    const remoteTxt = s.remote.files.get(REMOTE_PATH)!;
    expect(remoteTxt).not.toContain(B1);
    expect(remoteTxt).toContain(B2);
    expect(remoteTxt).toContain(B3);
    // Local: k001 pair gone; k002/k003 pairs and `current` untouched.
    expect(existsSync(join(s.keysDir, 'k001.ed25519'))).toBe(false);
    expect(existsSync(join(s.keysDir, 'k001.ed25519.pub'))).toBe(false);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(true);
    expect(existsSync(join(s.keysDir, 'k003.ed25519.pub'))).toBe(true);
    expect(readFileSync(join(s.keysDir, 'current'), 'utf8')).toBe('PEM-OF-k002.ed25519');
    // Registry: k001 purged with timestamp; others byte-identical in meaning.
    const reg = JSON.parse(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')) as KeyRegistry;
    const k1 = reg.lineage.find((e) => e.file === 'k001.ed25519')!;
    expect(k1.status).toBe('purged');
    expect(k1.purgedAt).toBe(NOW);
    expect(reg.lineage.find((e) => e.file === 'k002.ed25519')!.status).toBe('active');
    expect(reg.lineage.find((e) => e.file === 'k003.ed25519')!.status).toBe('retired');
    expect(existsSync(join(s.keysDir, 'rotate.lock'))).toBe(false); // lock released
  });

  it('nothing-due when every retired entry is still inside its window (zero remote calls)', async () => {
    const reg = standardRegistry();
    reg.lineage[0] = entry('k001.ed25519', B1, 'retired', { retiredAt: NOW - DAY_MS, purgeAt: NOW + 5 * DAY_MS });
    const s = baseSetup(reg);
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('nothing-due');
    expect(s.remote.calls).toHaveLength(0);
    expect(existsSync(join(s.keysDir, 'k001.ed25519'))).toBe(true);
  });

  it('never touches an active entry, even a corrupt one carrying a past purgeAt', async () => {
    const reg = standardRegistry();
    // Corrupt: active entry with a stale purgeAt. The status filter must keep
    // it out regardless.
    reg.lineage[1] = entry('k002.ed25519', B2, 'active', { purgeAt: NOW - DAY_MS });
    const s = baseSetup(reg);
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('purged'); // only k001 was due
    const remoteTxt = s.remote.files.get(REMOTE_PATH)!;
    expect(remoteTxt).toContain(B2); // active line survives
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(true);
    const regAfter = JSON.parse(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')) as KeyRegistry;
    expect(regAfter.lineage.find((e) => e.file === 'k002.ed25519')!.status).toBe('active');
  });

  // KEYS-1: the active-key guard must fire on registries as rotate writes
  // them. rotate.ts stores `active` as the bare keyId ("k002") while lineage
  // files carry the extension ("k002.ed25519"), so the guard has to resolve
  // the active entry (state.ts activeEntry) instead of comparing strings —
  // an exact compare never matches a rotate-written registry, and the corrupt
  // row below would otherwise lose the live credential line.
  it('refuses to purge the active key in the rotate-written form (bare keyId in active)', async () => {
    const reg: KeyRegistry = {
      version: 1,
      host: 'host1',
      active: 'k002', // the form rotate.ts:498 writes
      lineage: [
        entry('k002.ed25519', B2, 'retired', { retiredAt: NOW - 10 * DAY_MS, purgeAt: NOW - 1 * DAY_MS }),
      ],
    };
    const s = baseSetup(reg);
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('partial');
    if (outcome.status !== 'partial') return;
    expect(outcome.entries).toEqual([
      { file: 'k002.ed25519', result: 'failed', phase: 'remote', detail: 'refusing to purge the active key' },
    ]);
    expect(s.remote.calls).toHaveLength(0); // no removeExact ever fired
    expect(s.remote.files.get(REMOTE_PATH)).toContain(B2); // live line survives
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(true);
    expect(existsSync(join(s.keysDir, 'k002.ed25519.pub'))).toBe(true);
    const regAfter = JSON.parse(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')) as KeyRegistry;
    expect(regAfter.lineage.find((e) => e.file === 'k002.ed25519')!.status).toBe('retired'); // row untouched
  });

  it('refuses to purge the active key in the hand-written full-filename form (regression pin)', async () => {
    // active stays the full filename 'k002.ed25519' — the form hand-written
    // registries use. The canonical matcher (activeEntry) covers both forms;
    // this pin stops the KEYS-1 fix from trading one shape for the other.
    const reg: KeyRegistry = {
      version: 1,
      host: 'host1',
      active: 'k002.ed25519',
      lineage: [
        entry('k002.ed25519', B2, 'retired', { retiredAt: NOW - 10 * DAY_MS, purgeAt: NOW - 1 * DAY_MS }),
      ],
    };
    const s = baseSetup(reg);
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('partial');
    if (outcome.status !== 'partial') return;
    expect(outcome.entries[0]).toMatchObject({ file: 'k002.ed25519', result: 'failed', phase: 'remote' });
    expect(s.remote.calls).toHaveLength(0);
    expect(s.remote.files.get(REMOTE_PATH)).toContain(B2);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(true);
  });

  it('remote removal failure keeps files and leaves the registry row untouched', async () => {
    const s = baseSetup(standardRegistry());
    s.remote.removeMode = 'error-status';
    const regBefore = readFileSync(join(s.keysDir, 'registry.json'), 'utf8');
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('partial');
    if (outcome.status !== 'partial') return;
    expect(outcome.entries[0]).toMatchObject({ file: 'k001.ed25519', result: 'failed', phase: 'remote' });
    // Files kept (recoverable side of the sequencing ruling).
    expect(existsSync(join(s.keysDir, 'k001.ed25519'))).toBe(true);
    // Registry bytes unchanged.
    expect(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')).toBe(regBefore);
    // Remote file untouched.
    expect(s.remote.files.get(REMOTE_PATH)).toContain(B1);
  });

  it('local delete failure flags loudly: remote line gone, entry failed-local, registry retryable', async () => {
    const s = baseSetup(standardRegistry());
    // Make the private-key path a DIRECTORY so unlink fails with a non-ENOENT error.
    rmSync(join(s.keysDir, 'k001.ed25519'));
    mkdirSync(join(s.keysDir, 'k001.ed25519'));
    const logs: string[] = [];
    const regBefore = readFileSync(join(s.keysDir, 'registry.json'), 'utf8');
    const outcome = await purgeDue(s.ctx, { exec: s.remote, log: (m) => logs.push(m) });
    expect(outcome.status).toBe('partial');
    if (outcome.status !== 'partial') return;
    const e = outcome.entries[0];
    expect(e).toMatchObject({ file: 'k001.ed25519', result: 'failed', phase: 'local', localResidue: true });
    // Remote line IS gone (trust revoked first, per the sequencing ruling)...
    expect(s.remote.files.get(REMOTE_PATH)).not.toContain(B1);
    // ...registry row stays 'retired' so the next run retries the delete...
    expect(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')).toBe(regBefore);
    // ...and the failure was flagged loudly.
    expect(logs.some((l) => l.includes('residue flagged'))).toBe(true);
  });

  it('retries an entry whose remote line was already removed (idempotent partial purge)', async () => {
    const s = baseSetup(standardRegistry());
    // Simulate a previous run that removed the line but died before the
    // registry commit: line absent, files present, row still 'retired'.
    s.remote.files.set(REMOTE_PATH, s.remote.files.get(REMOTE_PATH)!.split('\n').filter((l) => !l.includes(B1)).join('\n') + '\n');
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('purged');
    if (outcome.status !== 'purged') return;
    expect(outcome.entries[0]).toMatchObject({ file: 'k001.ed25519', result: 'already-absent' });
    expect(existsSync(join(s.keysDir, 'k001.ed25519'))).toBe(false);
    const reg = JSON.parse(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')) as KeyRegistry;
    expect(reg.lineage.find((e) => e.file === 'k001.ed25519')!.status).toBe('purged');
  });

  it('registry commit failure: outcome failed, registry bytes unchanged, retry advertised', async () => {
    const s = baseSetup(standardRegistry());
    const regBefore = readFileSync(join(s.keysDir, 'registry.json'), 'utf8');
    const logs: string[] = [];
    const outcome = await purgeDue(s.ctx, { exec: s.remote, log: (m) => logs.push(m) }, {
      saveRegistryFn: () => {
        throw new Error('disk full');
      },
    });
    expect(outcome).toMatchObject({ status: 'failed', phase: 'commit' });
    expect(outcome.status === 'failed' && outcome.error).toContain('disk full');
    expect(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')).toBe(regBefore);
    expect(logs.some((l) => l.includes('retry is idempotent'))).toBe(true);
  });

  it('no registry -> skipped-unmanaged with zero remote calls', async () => {
    const s = baseSetup(standardRegistry());
    rmSync(join(s.keysDir, 'registry.json'));
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome).toMatchObject({ status: 'skipped-unmanaged' });
    expect(s.remote.calls).toHaveLength(0);
  });

  it('invalid registry (corrupt JSON) -> failed/registry, whole-host refusal', async () => {
    const s = baseSetup(standardRegistry());
    writeFileSync(join(s.keysDir, 'registry.json'), '{not json', 'utf8');
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome).toMatchObject({ status: 'failed', phase: 'registry' });
    expect(s.remote.calls).toHaveLength(0);
  });
});

describe('purgeForce', () => {
  it('ignores purgeAt: future-window retired entries are purged too', async () => {
    const s = baseSetup(standardRegistry());
    const outcome = await purgeForce(s.ctx, { exec: s.remote });
    expect(outcome.status).toBe('purged');
    if (outcome.status !== 'purged') return;
    const files = outcome.entries.map((e) => e.file).sort();
    expect(files).toEqual(['k001.ed25519', 'k003.ed25519']);
    const remoteTxt = s.remote.files.get(REMOTE_PATH)!;
    expect(remoteTxt).not.toContain(B1);
    expect(remoteTxt).not.toContain(B3);
    expect(remoteTxt).toContain(B2); // active untouched
    expect(existsSync(join(s.keysDir, 'k003.ed25519'))).toBe(false);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(true);
  });
});

describe('lock (shared with rotation)', () => {
  it('a held lock aborts the purge and leaves everything alone', async () => {
    const s = baseSetup(standardRegistry());
    const lockPath = join(s.keysDir, 'rotate.lock');
    writeFileSync(lockPath, '99999@2026-01-01T00:00:00.000Z\n', 'utf8');
    const outcome = await purgeDue(s.ctx, { exec: s.remote });
    expect(outcome).toMatchObject({ status: 'skipped-locked', lockPath });
    expect(readFileSync(lockPath, 'utf8')).toBe('99999@2026-01-01T00:00:00.000Z\n');
    expect(s.remote.calls).toHaveLength(0);
    expect(existsSync(join(s.keysDir, 'k001.ed25519'))).toBe(true);
  });
});

// keyPurgeResult honesty: `performed` must match reality. The partial branch
// used to claim performed: true unconditionally - even when every entry
// failed and the text said "done: none". Zero completed purges is a no-op
// that happened, not work that happened.

const partial = (entries: Array<{ file: string; result: string; phase?: string; detail?: string }>): PurgeOutcome =>
  ({ status: 'partial', entries } as unknown as PurgeOutcome);

describe('keyPurgeResult performed flag', () => {
  it('partial with zero completed purges reports performed: false', () => {
    const r = keyPurgeResult('host1', partial([
      { file: 'k001.ed25519', result: 'failed', phase: 'remote', detail: 'refusing to purge the active key' },
    ]));
    expect((r.structuredContent as { performed: boolean }).performed).toBe(false);
    const text = (r.content[0] as { text: string }).text;
    expect(text).toContain('done: none');
    expect(text).toContain('refusing to purge the active key');
  });

  it('partial with at least one completed purge reports performed: true', () => {
    const r = keyPurgeResult('host1', partial([
      { file: 'k001.ed25519', result: 'purged' },
      { file: 'k002.ed25519', result: 'failed', phase: 'remote', detail: 'no such file' },
    ]));
    expect((r.structuredContent as { performed: boolean }).performed).toBe(true);
  });

  it('full purge reports performed: true', () => {
    const r = keyPurgeResult('host1', {
      status: 'purged',
      entries: [{ file: 'k001.ed25519', result: 'purged' }],
    } as unknown as PurgeOutcome);
    expect((r.structuredContent as { performed: boolean }).performed).toBe(true);
  });
});


// --- fake executor: independent in-memory implementation of the file contract ---
// It parses the generated command the way a real transport would deliver it
// (verbatim script text), pulls the base64 payloads, and applies the SAME
// semantics the PowerShell script implements (blob-only matching, refuse on
// missing file / zero matches, temp+replace writes). The module under test is
// still exercised for real: command building, payload encoding, sentinel
// parsing, record construction, refusal plumbing.

const BLOB_A = 'AAAAC3NzaC1lZDI1NTE5AAAAIC+6WyyiRbYS71NQHRn3bKsF3QycpiKlgQuUbSKtWA7C';
const BLOB_B = 'AAAAC3NzaC1lZDI1NTE5AAAAIBbbBBBBbbbbBBBBbbbbBBBBbbbbBBBBbbbbBBBB';
const BLOB_C = 'AAAAC3NzaC1lZDI1NTE5AAAAICCCccccccccccccccccccccccccccccccccccccc';
const LINE_A = `ssh-ed25519 ${BLOB_A} ps-sshd@X1`;
const LINE_B = `ssh-ed25519 ${BLOB_B} other-comment`;
const LINE_C = `ssh-ed25519 ${BLOB_C} brand-new-key`;
const LINE_A2 = `ssh-ed25519 ${BLOB_A} same-blob-different-comment`;

interface FakeResult {
  exit: number;
  body: Record<string, unknown>;
}

class FakeRemote implements RemoteExec {
  files = new Map<string, string>();
  /** Count of actual file-content writes (Move-Item equivalents). */
  writes = 0;
  calls: string[] = [];
  /** When set, the next exec returns this instead of running (transport fault). */
  fault: RemoteExecResult | null = null;

  async exec(command: string): Promise<RemoteExecResult> {
    this.calls.push(command);
    if (this.fault) {
      const f = this.fault;
      this.fault = null;
      return f;
    }
    const op = /\$op='(\w+)'/.exec(command)?.[1];
    const payloads = [...command.matchAll(/FromBase64String\('([^']*)'\)/g)].map((m) =>
      Buffer.from(m[1], 'base64').toString('utf8'),
    );
    if (!op || payloads.length !== 2) throw new Error(`fake: unparseable command (op=${op}, payloads=${payloads.length})`);
    const [payload, path] = payloads;
    const result = this.apply(op, payload, path);
    return { exit: result.exit, stdout: `${AUTHZ_RESULT_PREFIX}${JSON.stringify(result.body)}\n`, stderr: '' };
  }

  private split(raw: string): { lines: string[]; trail: boolean } {
    if (raw === '') return { lines: [], trail: false };
    const lines = raw.split(/\r\n|\n/);
    const trail = raw.endsWith('\n');
    if (trail && lines.length > 1) lines.splice(lines.length - 1, 1);
    return { lines, trail };
  }

  private apply(op: string, payload: string, path: string): FakeResult {
    const raw = this.files.get(path);
    const refused = (reason: string, before = 0, after = 0): FakeResult => ({
      exit: 0,
      body: { status: 'refused', reason, linesBefore: before, linesAfter: after, matched: 0, verified: false },
    });
    if (raw === undefined) return refused('file-missing');
    const { lines, trail } = this.split(raw);
    const nl = raw.includes('\r\n') ? '\r\n' : '\n';

    if (op === 'read') {
      return {
        exit: 0,
        body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: 0, verified: true, lines },
      };
    }
    if (op === 'append') {
      const m = /^\s*\S+\s+(\S+)/.exec(payload);
      if (!m) {
        return {
          exit: 0,
          body: { status: 'error', reason: 'malformed-public-line', linesBefore: 0, linesAfter: 0, matched: 0, verified: false },
        };
      }
      const blob = m[1];
      const found = lines.filter((l) => /^\s*\S+\s+(\S+)/.exec(l)?.[1] === blob).length;
      if (found > 0) {
        return {
          exit: 0,
          body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: found, verified: true },
        };
      }
      const add = payload.replace(/^[\r\n]+|[\r\n]+$/g, '');
      const next = [...lines, add].join(nl) + (trail ? nl : '');
      this.files.set(path, next);
      this.writes++;
      return {
        exit: 0,
        body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length + 1, matched: 0, verified: true },
      };
    }
    if (op === 'remove') {
      const keep: string[] = [];
      let rem = 0;
      for (const l of lines) {
        if (/^\s*\S+\s+(\S+)/.exec(l)?.[1] === payload) rem++;
        else keep.push(l);
      }
      if (rem === 0) return refused('no-match', lines.length, lines.length);
      const next = keep.join(nl) + (trail && keep.length > 0 ? nl : '');
      this.files.set(path, next);
      this.writes++;
      return {
        exit: 0,
        body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: keep.length, matched: rem, verified: true },
      };
    }
    throw new Error(`fake: unknown op ${op}`);
  }
}

describe('RemoteAuthorizedKeys (fake exec)', () => {
  const PATH = 'C:\\fake\\authorized_keys';
  let fake: FakeRemote;
  let keys: RemoteAuthorizedKeys;

  beforeEach(() => {
    fake = new FakeRemote();
    fake.files.set(PATH, `${LINE_A}\r\n${LINE_B}\r\n`);
    keys = new RemoteAuthorizedKeys(fake, PATH);
  });

  it('readLines returns lines in order and tolerates CRLF', async () => {
    const { lines, record } = await keys.readLines();
    expect(lines).toEqual([LINE_A, LINE_B]);
    expect(record.status).toBe('ok');
    expect(record.linesBefore).toBe(2);
    expect(record.matched).toBe(0);
    expect(record.verified).toBe(true);
    expect(record.exit).toBe(0);
  });

  it('readLines refuses (and returns nothing) when the file is missing', async () => {
    const missing = new RemoteAuthorizedKeys(fake, 'C:\\fake\\nope');
    const { lines, record } = await missing.readLines();
    expect(lines).toEqual([]);
    expect(record.status).toBe('refused');
    expect(record.reason).toBe('file-missing');
  });

  it('appendIfAbsent appends once, then is idempotent on blob match', async () => {
    const before = fake.files.get(PATH);
    const r1 = await keys.appendIfAbsent(LINE_C);
    expect(r1).toMatchObject({ status: 'ok', matched: 0, linesBefore: 2, linesAfter: 3, verified: true });
    const afterFirst = fake.files.get(PATH);
    expect(afterFirst).toBe(`${before}${LINE_C}\r\n`);
    expect(fake.writes).toBe(1);

    const r2 = await keys.appendIfAbsent(LINE_C);
    expect(r2).toMatchObject({ status: 'ok', matched: 1, linesBefore: 3, linesAfter: 3 });
    expect(fake.files.get(PATH)).toBe(afterFirst); // second call wrote nothing
    expect(fake.writes).toBe(1);
  });

  it('appendIfAbsent is idempotent across comments: same blob + new comment adds nothing', async () => {
    // LINE_A2 shares BLOB_A with the existing LINE_A — blob is the identity,
    // so this must report the existing line (matched=1) and write nothing.
    const before = fake.files.get(PATH);
    const r = await keys.appendIfAbsent(LINE_A2);
    expect(r).toMatchObject({ status: 'ok', matched: 1, linesBefore: 2, linesAfter: 2 });
    expect(fake.files.get(PATH)).toBe(before);
    expect(fake.writes).toBe(0);
  });

  it('appendIfAbsent REFUSES to create a missing file from scratch', async () => {
    const missing = new RemoteAuthorizedKeys(fake, 'C:\\fake\\nope');
    const r = await missing.appendIfAbsent(LINE_A);
    expect(r).toMatchObject({ status: 'refused', reason: 'file-missing', verified: false });
    expect(fake.writes).toBe(0);
    expect(fake.files.has('C:\\fake\\nope')).toBe(false);
  });

  it('appendIfAbsent rejects a malformed pubLine BEFORE any exec', async () => {
    await expect(keys.appendIfAbsent('not-a-key-line')).rejects.toThrow(/<key-type> <base64-blob>/);
    await expect(keys.appendIfAbsent('ssh-ed25519 !!!not-b64!!!')).rejects.toThrow();
    expect(fake.calls).toHaveLength(0);
  });

  it('removeExact removes only the blob-matching line, byte-preserving the rest', async () => {
    const r = await keys.removeExact(BLOB_A, 'advisory note: rotation k002');
    expect(r).toMatchObject({ status: 'ok', matched: 1, linesBefore: 2, linesAfter: 1, verified: true });
    expect(r.note).toBe('advisory note: rotation k002'); // note is local-only metadata
    expect(fake.files.get(PATH)).toBe(`${LINE_B}\r\n`);
  });

  it('removeExact treats same blob + different comment as the SAME key (blob is authority)', async () => {
    fake.files.set(PATH, `${LINE_A}\r\n${LINE_A2}\r\n${LINE_B}\r\n`);
    const r = await keys.removeExact(BLOB_A);
    expect(r).toMatchObject({ status: 'ok', matched: 2, linesAfter: 1 });
    expect(fake.files.get(PATH)).toBe(`${LINE_B}\r\n`);
  });

  it('removeExact keeps a near-miss (same comment, different blob)', async () => {
    fake.files.set(PATH, `ssh-ed25519 ${BLOB_A} shared-comment\r\nssh-ed25519 ${BLOB_B} shared-comment\r\n`);
    const r = await keys.removeExact(BLOB_A);
    expect(r).toMatchObject({ status: 'ok', matched: 1, linesAfter: 1 });
    expect(fake.files.get(PATH)).toBe(`ssh-ed25519 ${BLOB_B} shared-comment\r\n`);
  });

  it('removeExact REFUSES a zero-match removal instead of wiping the file', async () => {
    const before = fake.files.get(PATH);
    const r = await keys.removeExact('AAAAC3NzaC1lZDI1NTE5AAAAINEVENTUALLYNOTPRESENT000000000000');
    expect(r).toMatchObject({ status: 'refused', reason: 'no-match', linesBefore: 2, linesAfter: 2, matched: 0, verified: false });
    expect(fake.files.get(PATH)).toBe(before);
    expect(fake.writes).toBe(0);
  });

  it('removeExact refuses when the remote file is missing', async () => {
    const missing = new RemoteAuthorizedKeys(fake, 'C:\\fake\\nope');
    const r = await missing.removeExact(BLOB_A);
    expect(r).toMatchObject({ status: 'refused', reason: 'file-missing' });
  });

  it('removeExact rejects a non-base64 blob BEFORE any exec', async () => {
    await expect(keys.removeExact('not base64; rm -rf /')).rejects.toThrow(/base64/);
    expect(fake.calls).toHaveLength(0);
  });

  it('surfaces a PS-reported error status as a record, not a throw', async () => {
    // Simulate the malformed-public-line branch without going through validation
    // by answering the next call with an error payload directly.
    fake.fault = { exit: 1, stdout: `${AUTHZ_RESULT_PREFIX}${JSON.stringify({ status: 'error', reason: 'write-failed: disk on fire', linesBefore: 2, linesAfter: 2, matched: 0, verified: false })}\n`, stderr: '' };
    const r = await keys.appendIfAbsent(LINE_A);
    expect(r).toMatchObject({ status: 'error', reason: 'write-failed: disk on fire', verified: false });
    expect(r.exit).toBe(1); // T3.3: the record carries the PS exit code
  });

  it('throws when the sentinel marker is missing (transport failure)', async () => {
    fake.fault = { exit: 1, stdout: 'windows power shell rendered something else entirely\n', stderr: 'boom' };
    await expect(keys.readLines()).rejects.toThrow(/no AUTHZ_RESULT marker/);
  });

  it('throws when the sentinel payload is not valid JSON', async () => {
    fake.fault = { exit: 0, stdout: `${AUTHZ_RESULT_PREFIX}not json{{{\n`, stderr: '' };
    await expect(keys.readLines()).rejects.toThrow(/no AUTHZ_RESULT marker/);
  });
});

describe('command wire hygiene', () => {
  const nastyComment = "it's a \"test\" with `backticks` and $dollar and\nnewline";
  const line = `ssh-ed25519 ${BLOB_A} ${nastyComment}`;
  const path = 'C:\\Users\\Some One\\authorized_keys';

  it('carries every dynamic string only as base64', () => {
    const cmd = buildCommand('append', Buffer.from(line, 'utf8').toString('base64'), Buffer.from(path, 'utf8').toString('base64'));
    expect(cmd).not.toContain("it's");
    expect(cmd).not.toContain('Some One');
    expect(cmd).not.toContain(BLOB_A); // even the blob travels encoded, not inline
    const literals = [...cmd.matchAll(/FromBase64String\('([^']*)'\)/g)].map((m) => m[1]);
    expect(literals).toHaveLength(2);
    expect(Buffer.from(literals[0], 'base64').toString('utf8')).toBe(line);
    expect(Buffer.from(literals[1], 'base64').toString('utf8')).toBe(path);
  });

  it('never emits a PS backtick escape and stays single-line', () => {
    const cmd = buildCommand('remove', Buffer.from(BLOB_A, 'utf8').toString('base64'), Buffer.from(path, 'utf8').toString('base64'));
    expect(cmd).not.toContain('`');
    expect(cmd).not.toContain('\n');
    expect(cmd.startsWith("$ErrorActionPreference='Stop'; try {")).toBe(true);
    expect(cmd).toContain('$op=\'remove\';');
    expect(cmd.trimEnd().endsWith('exit 1 }')).toBe(true);
  });

  it('tags every op with its name for self-identifying commands', () => {
    for (const op of ['read', 'append', 'remove'] as const) {
      const cmd = buildCommand(op, '', '');
      expect(cmd).toContain(`$op='${op}';`);
      expect(cmd).toContain(AUTHZ_RESULT_PREFIX.trim());
    }
  });
});

describe('blobOfAuthorizedLine', () => {
  it('extracts column 2 and rejects garbage', () => {
    expect(blobOfAuthorizedLine(LINE_A)).toBe(BLOB_A);
    expect(blobOfAuthorizedLine(`  ssh-ed25519 ${BLOB_A}   spaced  comment `)).toBe(BLOB_A);
    expect(blobOfAuthorizedLine('garbage')).toBeNull();
    expect(blobOfAuthorizedLine('')).toBeNull();
  });
});


// ---------------------------------------------------------------- fakes ----

const OLD_BLOB = 'OLDBLOBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const OLD_LINE = `ssh-ed25519 ${OLD_BLOB} old-comment`;

/** In-memory executor mirroring src/keys/remote.ts semantics (op-tagged
 *  commands, base64 payloads, blob-only matching, refuse-on-missing). */
class FakeExecRotate {
  files = new Map<string, string>();
  calls: string[] = [];
  writes = 0;
  /** 'run' = normal; 'throw' = the channel dies on REMOVE (simulates rollback transport failure). */
  removeMode: 'run' | 'throw' = 'run';

  async exec(command: string): Promise<RemoteExecResult> {
    this.calls.push(command);
    const op = /\$op='(\w+)'/.exec(command)?.[1];
    const payloads = [...command.matchAll(/FromBase64String\('([^']*)'\)/g)].map((m) =>
      Buffer.from(m[1], 'base64').toString('utf8'),
    );
    if (!op || payloads.length !== 2) throw new Error(`fake: unparseable command (op=${op})`);
    const [payload, path] = payloads;
    if (op === 'remove' && this.removeMode === 'throw') throw new Error('channel died mid-rollback');
    const raw = this.files.get(path);
    const mk = (body: Record<string, unknown>): RemoteExecResult => ({
      exit: 0,
      stdout: `${AUTHZ_RESULT_PREFIX}${JSON.stringify(body)}\n`,
      stderr: '',
    });
    if (raw === undefined) {
      return mk({ status: 'refused', reason: 'file-missing', linesBefore: 0, linesAfter: 0, matched: 0, verified: false });
    }
    // Mirror remote.ts line semantics: trailing newline state is detected and
    // preserved (the PS script drops the phantom last element after a final
    // newline, then re-adds it only if the file had one).
    const wasTrailing = raw.endsWith('\n');
    let lines = raw === '' ? [] : raw.split(/\r?\n/);
    if (wasTrailing && lines.length > 1) lines = lines.slice(0, -1);
    if (op === 'read') {
      return mk({ status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: 0, verified: true, lines });
    }
    if (op === 'append') {
      const m = /^\s*\S+\s+(\S+)/.exec(payload);
      if (!m) return mk({ status: 'error', reason: 'malformed-public-line', linesBefore: 0, linesAfter: 0, matched: 0, verified: false });
      const blob = m[1];
      const found = lines.filter((l) => /^\s*\S+\s+(\S+)/.exec(l)?.[1] === blob).length;
      if (found > 0) {
        return mk({ status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: found, verified: true });
      }
      this.files.set(path, [...lines, payload.replace(/^[\r\n]+|[\r\n]+$/g, '')].join('\n') + (wasTrailing ? '\n' : ''));
      this.writes++;
      return mk({ status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length + 1, matched: 0, verified: true });
    }
    if (op === 'remove') {
      const keep: string[] = [];
      let rem = 0;
      for (const l of lines) {
        if (/^\s*\S+\s+(\S+)/.exec(l)?.[1] === payload) rem++;
        else keep.push(l);
      }
      if (rem === 0) {
        return mk({ status: 'refused', reason: 'no-match', linesBefore: lines.length, linesAfter: lines.length, matched: 0, verified: false });
      }
      this.files.set(path, keep.join('\n') + (wasTrailing && keep.length > 0 ? '\n' : ''));
      this.writes++;
      return mk({ status: 'ok', reason: '', linesBefore: lines.length, linesAfter: keep.length, matched: rem, verified: true });
    }
    throw new Error(`fake: unknown op ${op}`);
  }
}

class FakeVerify {
  calls: { pem: string; currentAtCall: string | null }[] = [];
  fail = false;
  constructor(private readonly currentPath: string) {}
  async verify(pem: string): Promise<void> {
    this.calls.push({
      pem,
      currentAtCall: existsSync(this.currentPath) ? readFileSync(this.currentPath, 'utf8') : null,
    });
    if (this.fail) throw new Error('auth failed: candidate key rejected');
  }
}

// --------------------------------------------------------------- fixture ----

let rotateDir: string;

function setup(ageMs: number = 30 * DAY_MS): {
  root: string;
  keysDir: string;
  remote: FakeExecRotate;
  verify: FakeVerify;
  ctx: Parameters<typeof rotateIfNeeded>[0];
  adapters: RotationAdapters;
} {
  rotateDir = mkdtempSync(join(tmpdir(), 'ctl-rot-'));
  const root = rotateDir;
  const keysDir = join(root, 'host1');
  mkdirSync(keysDir, { recursive: true });
  const reg: KeyRegistry = {
    version: 1,
    host: 'host1',
    active: 'k001',
    lineage: [
      {
        file: 'k001.ed25519',
        pubBlob: OLD_BLOB,
        comment: 'control-mcp-rotate@host1',
        createdAt: new Date(NOW - ageMs).toISOString(),
        status: 'active',
      },
    ],
  };
  saveRegistry('host1', reg, root);
  writeFileSync(join(keysDir, 'k001.ed25519'), 'OLD-PRIVATE-PEM', 'utf8');
  writeFileSync(join(keysDir, 'current'), 'OLD-PRIVATE-PEM', 'utf8');
  const remote = new FakeExecRotate();
  remote.files.set(REMOTE_PATH, `${OLD_LINE}\n`);
  const verify = new FakeVerify(join(keysDir, 'current'));
  const ctx = {
    hostName: 'host1',
    privateKeyPath: join(keysDir, 'current'),
    remoteAuthKeysPath: REMOTE_PATH,
    keysRoot: root,
    now: () => NOW,
  };
  return { root, keysDir, remote, verify, ctx, adapters: { exec: remote, verify: (p: string) => verify.verify(p) } };
}

beforeEach(() => {
  /* setup() creates its own temp dir per test */
});
afterEach(() => {
  if (rotateDir) rmSync(rotateDir, { recursive: true, force: true });
});

// ------------------------------------------------------------------ tests ----

describe('rotateForce happy path', () => {
  it('rotates in order: verify BEFORE any current swap; commits registry + remote', async () => {
    const s = setup(1 * DAY_MS); // young — force bypasses the age gate
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome.status).toBe('rotated');
    if (outcome.status !== 'rotated') return;
    expect(outcome.keyId).toBe('k002');
    // The draw count rides along on the outcome: a count of generate+verify
    // draws for this pair, not a defect-rate claim (bounded by the retry cap).
    expect(outcome.draws).toBeGreaterThanOrEqual(1);
    expect(outcome.draws).toBeLessThanOrEqual(3);
    expect(outcome.inject.status).toBe('ok');

    // Ordering proof: at verify time, `current` still held the OLD key.
    expect(s.verify.calls).toHaveLength(1);
    expect(s.verify.calls[0].currentAtCall).toBe('OLD-PRIVATE-PEM');

    // Lineage files written; current swapped to the new private material.
    const newPem = readFileSync(join(s.keysDir, 'k002.ed25519'), 'utf8');
    expect(newPem).toBe(s.verify.calls[0].pem);
    expect(existsSync(join(s.keysDir, 'k002.ed25519.pub'))).toBe(true);
    expect(readFileSync(join(s.keysDir, 'current'), 'utf8')).toBe(newPem);

    // Registry committed: k001 retired with the 30-day purge schedule, k002 active.
    const reg = loadRegistry('host1', s.root)!;
    expect(reg.active).toBe('k002');
    const old = reg.lineage.find((e) => e.file === 'k001.ed25519')!;
    expect(old.status).toBe('retired');
    expect(old.retiredAt).toBe(NOW);
    expect(old.purgeAt).toBe(NOW + PURGE_AFTER_DAYS * DAY_MS);
    const fresh = reg.lineage.find((e) => e.file === 'k002.ed25519')!;
    expect(fresh.status).toBe('active');
    expect(fresh.comment).toBe('control-mcp-rotate@host1');
    expect(Date.parse(fresh.createdAt)).toBe(NOW);

    // Remote: old line untouched, new line present, lock released.
    const remoteTxt = s.remote.files.get(REMOTE_PATH)!;
    expect(remoteTxt).toContain(OLD_BLOB);
    const newBlob = readFileSync(join(s.keysDir, 'k002.ed25519.pub'), 'utf8').trim().split(' ')[1];
    expect(remoteTxt).toContain(newBlob);
    expect(existsSync(join(s.keysDir, 'rotate.lock'))).toBe(false);
  });

  it('rotateIfNeeded rotates a key past the 7-day boundary', async () => {
    const s = setup(ROTATE_AFTER_DAYS * DAY_MS + 60_000);
    const outcome = await rotateIfNeeded(s.ctx, s.adapters);
    expect(outcome.status).toBe('rotated');
  });
});

describe('age gate', () => {
  it('skips a young key with zero remote calls and zero new files', async () => {
    const s = setup(1 * DAY_MS);
    const outcome = await rotateIfNeeded(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'skipped-young', keyId: 'k001', ageDays: 1 });
    expect(s.remote.calls).toHaveLength(0);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(false);
  });

  it('boundary: exactly 7d old rotates; 7d minus a minute skips', async () => {
    const at = setup(ROTATE_AFTER_DAYS * DAY_MS);
    expect((await rotateIfNeeded(at.ctx, at.adapters)).status).toBe('rotated');

    const just = setup(ROTATE_AFTER_DAYS * DAY_MS - 60_000);
    expect((await rotateIfNeeded(just.ctx, just.adapters)).status).toBe('skipped-young');
  });
});

describe('failure handling', () => {
  it('inject refusal (missing remote file): failed, nothing written anywhere', async () => {
    const s = setup(30 * DAY_MS);
    s.remote.files.delete(REMOTE_PATH);
    const regBefore = readFileSync(join(s.keysDir, 'registry.json'), 'utf8');
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'failed', phase: 'inject' });
    expect(s.verify.calls).toHaveLength(0); // never reached the trust gate
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(false);
    expect(readFileSync(join(s.keysDir, 'current'), 'utf8')).toBe('OLD-PRIVATE-PEM');
    expect(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')).toBe(regBefore);
    expect(s.remote.files.has(REMOTE_PATH)).toBe(false); // file still not created
  });

  it('verify failure: remote line rolled back, local state untouched, no orphan', async () => {
    const s = setup(30 * DAY_MS);
    s.verify.fail = true;
    const regBefore = readFileSync(join(s.keysDir, 'registry.json'), 'utf8');
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'failed', phase: 'verify' });
    expect(outcome.status === 'failed' && outcome.orphanLineLeft).toBeUndefined();
    // The injected line was REMOVED (orphan policy): remote is back to pre-rotation.
    expect(s.remote.files.get(REMOTE_PATH)).toBe(`${OLD_LINE}\n`);
    expect(s.verify.calls).toHaveLength(1);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(false);
    expect(readFileSync(join(s.keysDir, 'current'), 'utf8')).toBe('OLD-PRIVATE-PEM');
    expect(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')).toBe(regBefore);
  });

  it('verify failure + rollback channel loss: orphanLineLeft=true, line stays', async () => {
    const s = setup(30 * DAY_MS);
    s.verify.fail = true;
    s.remote.removeMode = 'throw';
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'failed', phase: 'verify', orphanLineLeft: true });
    // The injected line is still there — flagged, not silently dropped.
    const txt = s.remote.files.get(REMOTE_PATH)!;
    expect(txt).not.toBe(`${OLD_LINE}\n`);
    expect(txt.split('\n').filter((l) => l.trim() !== '').length).toBe(2);
  });

  it('exec throws during inject: failed outcome, never a raw throw', async () => {
    const s = setup(30 * DAY_MS);
    const adapters: RotationAdapters = {
      exec: { exec: async () => { throw new Error('net down'); } },
      verify: (p: string) => s.verify.verify(p),
    };
    const outcome = await rotateForce(s.ctx, adapters);
    expect(outcome).toMatchObject({ status: 'failed', phase: 'inject' });
    expect(outcome.status === 'failed' && outcome.error).toContain('net down');
  });

  it('registry-save failure: current restored, remote rolled back, files cleaned', async () => {
    const s = setup(30 * DAY_MS);
    const regBefore = readFileSync(join(s.keysDir, 'registry.json'), 'utf8');
    const outcome = await rotateForce(s.ctx, s.adapters, {
      saveRegistryFn: () => {
        throw new Error('disk full');
      },
    });
    expect(outcome).toMatchObject({ status: 'failed', phase: 'commit' });
    expect(outcome.status === 'failed' && outcome.error).toContain('disk full');
    // `current` rolled back to the previous key material.
    expect(readFileSync(join(s.keysDir, 'current'), 'utf8')).toBe('OLD-PRIVATE-PEM');
    // Registry file untouched (atomic save never landed).
    expect(readFileSync(join(s.keysDir, 'registry.json'), 'utf8')).toBe(regBefore);
    // Remote rolled back; partial lineage files deleted.
    expect(s.remote.files.get(REMOTE_PATH)).toBe(`${OLD_LINE}\n`);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(false);
    expect(existsSync(join(s.keysDir, 'k002.ed25519.pub'))).toBe(false);
  });

  it('unreadable previous active key: refuses before any mutation (G0/QW-01)', async () => {
    const s = setup(30 * DAY_MS);
    // Make the active lineage file unreadable: a directory with the same name
    // makes readFileSync throw (EISDIR/EPERM), standing in for an I/O fault.
    const activeFile = join(s.keysDir, 'k001.ed25519');
    rmSync(activeFile);
    mkdirSync(activeFile);
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'failed', phase: 'commit' });
    expect(outcome.status === 'failed' && outcome.error).toContain('unreadable');
    // Nothing was mutated: no remote calls, remote file untouched, no new
    // lineage files, and `current` still holds the previous material.
    expect(s.remote.calls).toHaveLength(0);
    expect(s.remote.files.get(REMOTE_PATH)).toBe(`${OLD_LINE}\n`);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(false);
    expect(readFileSync(join(s.keysDir, 'current'), 'utf8')).toBe('OLD-PRIVATE-PEM');
  });
});

describe('lock', () => {
  it('a held lock aborts the second rotator and is left alone', async () => {
    const s = setup(30 * DAY_MS);
    const lockPath = join(s.keysDir, 'rotate.lock');
    writeFileSync(lockPath, '99999@2026-01-01T00:00:00.000Z\n', 'utf8');
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'skipped-locked', lockPath });
    expect(readFileSync(lockPath, 'utf8')).toBe('99999@2026-01-01T00:00:00.000Z\n'); // not stolen, not removed
    expect(s.remote.calls).toHaveLength(0);
    expect(existsSync(join(s.keysDir, 'k002.ed25519'))).toBe(false);
  });

  it('stale lock (>10min by mtime) is stolen and the rotation proceeds', async () => {
    const s = setup(30 * DAY_MS);
    const lockPath = join(s.keysDir, 'rotate.lock');
    writeFileSync(lockPath, '12345@long-ago\n', 'utf8');
    const past = new Date(Date.now() - LOCK_STALE_MS - 60_000);
    utimesSync(lockPath, past, past);
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome.status).toBe('rotated');
    expect(existsSync(lockPath)).toBe(false); // released after rotation
  });
});

describe('managed gate', () => {
  it('a key path outside the keys dir is never rotated, even with force', async () => {
    const s = setup(30 * DAY_MS);
    const ctx = { ...s.ctx, privateKeyPath: join(s.root, 'elsewhere', 'id_ed25519') };
    const outcome = await rotateForce(ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'skipped-unmanaged' });
    expect(s.remote.calls).toHaveLength(0);
  });

  it('a host without a registry is skipped-unmanaged with zero remote calls', async () => {
    const s = setup(30 * DAY_MS);
    rmSync(join(s.keysDir, 'registry.json'));
    const outcome = await rotateIfNeeded(s.ctx, s.adapters);
    expect(outcome).toMatchObject({ status: 'skipped-unmanaged' });
    expect(s.remote.calls).toHaveLength(0);
  });
});

describe('lineage numbering', () => {
  it('picks max-scan + 1, surviving leftover files from failed attempts', async () => {
    const s = setup(30 * DAY_MS);
    writeFileSync(join(s.keysDir, 'k007.ed25519'), 'LEFTOVER', 'utf8');
    const outcome = await rotateForce(s.ctx, s.adapters);
    expect(outcome.status).toBe('rotated');
    expect(outcome.status === 'rotated' && outcome.keyId).toBe('k008');
  });
});


// ps-sshd binary resolution (cycle-4 A2): env override first, then the
// in-tree checkout, then the deployed service binary. This suite only runs
// `keygen` (no server, no listening port), but an unresolved binary must
// skip loudly — never throw ENOENT out of beforeAll: every candidate path
// tried is named in the warning.
const REPO_ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const EXE_CANDIDATES: string[] = [
  process.env.PS_SSHD_EXE,
  join(REPO_ROOT, 'src', 'ps-sshd', 'build', 'Release', 'ps-sshd.exe'),
  'C:\\Program Files\\ps-sshd\\ps-sshd.exe',
].filter((p): p is string => p !== undefined && p.length > 0);
// A candidate must be a real file: existsSync also accepts a leftover
// directory or a dangling entry, and spawning one fails obscurely.
const isRealFile = (p: string): boolean => {
  try {
    return statSync(p).isFile();
  } catch {
    return false;
  }
};
const EXE = EXE_CANDIDATES.find(isRealFile);
const SERVER_AVAILABLE = EXE !== undefined;
const EXE_PATH: string = EXE ?? EXE_CANDIDATES[0];
if (!SERVER_AVAILABLE) {
  console.warn(
    `keys-rotate-readytimeout: no ps-sshd binary found — tried, in order:\n  ${EXE_CANDIDATES.join('\n  ')}\nsuite skipped (set PS_SSHD_EXE, or build src/ps-sshd)`,
  );
}

// F22 regression: createSshAdapters().exec must honor opts.readyTimeoutMs.
// The old code hardcoded 15000 in oneShotExec (verify already honored the
// option). The blackhole server below accepts TCP but never sends an SSH
// banner, so the only thing that can end the attempt is readyTimeout — with
// 800 ms configured, the result must arrive in ~1 s, not ~15 s.
describe.skipIf(!SERVER_AVAILABLE)('oneShotExec readyTimeout (F22)', () => {
  let blocker: Server;
  let port = 0;
  let dir = '';
  let keyPath = '';

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'f22-'));
    // Real key material via ps-sshd's own keygen (ssh2's generateKeySync is
    // not available in this build); the key is only used to get PAST key
    // parsing so the handshake blackhole is what decides the timing.
    execFileSync(EXE_PATH, ['keygen', '--key-name', 'f22', '--ssh-dir', dir], {
      stdio: 'ignore',
    });
    keyPath = join(dir, 'f22');
    blocker = createServer(() => {
      // Hold the socket open and send nothing: deterministic handshake blackhole.
    });
    await new Promise<void>((resolve) => blocker.listen(0, '127.0.0.1', resolve));
    port = (blocker.address() as AddressInfo).port;
  });

  afterAll(() => {
    // Tolerate a beforeAll that never reached the server creation (e.g.
    // keygen against a broken binary): closing an uncreated handle throws
    // and masks the real failure.
    if (blocker) blocker.close();
    rmSync(dir, { recursive: true, force: true });
  });

  it('fails fast at opts.readyTimeoutMs, not the hardcoded 15s', async () => {
    const adapters = createSshAdapters({
      address: '127.0.0.1',
      port,
      username: 'f22',
      privateKeyPath: keyPath,
      readyTimeoutMs: 800,
      execTimeoutMs: 30000,
    });
    const t0 = Date.now();
    const res = await adapters.exec.exec('Write-Output no-such-host');
    const elapsed = Date.now() - t0;
    expect(res.exit).toBeNull();
    expect(res.stderr).toMatch(/handshake|timed out|timeout/i);
    expect(elapsed).toBeLessThan(5000); // pre-fix this measured ~15000
  }, 25000);
});


// Isolated tool-level tests for key_rotate's status path (read-only, no ssh).
// registerTools is invoked against a fake server that just captures the
// registered callbacks; the ssh stub throws if anything ever dials it.
// rotate/purge action wiring is covered by the engine suites (keys-rotate /
// keys-purge) plus the live driver status run — the driver path is the
// integration proof lead authorized pre-GATE.

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{ content?: { type: string; text?: string }[]; structuredContent?: Record<string, unknown>; isError?: boolean }>;
}

let toolDir: string | undefined;
let prevKeysDir: string | undefined;

function capture(): Map<string, Captured> {
  const tools = new Map<string, Captured>();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async () => {
      throw new Error('stub ssh must not be called by status');
    },
  } as unknown as SshTransport;
  const dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  // No monitors were started; disposing exercises the teardown contract.
  dispose();
  return tools;
}


describe('key_rotate tool (status path, isolated)', () => {
  beforeEach(() => {
    prevKeysDir = process.env.CONTROL_MCP_KEYS_DIR;
    toolDir = mkdtempSync(join(tmpdir(), 'ctl-tool-'));
    process.env.CONTROL_MCP_KEYS_DIR = toolDir;
  });

  afterEach(() => {
    if (prevKeysDir === undefined) delete process.env.CONTROL_MCP_KEYS_DIR;
    else process.env.CONTROL_MCP_KEYS_DIR = prevKeysDir;
    if (toolDir) rmSync(toolDir, { recursive: true, force: true });
    toolDir = undefined;
  });
  it('is registered with the documented actions', () => {
    const tools = capture();
    expect(tools.has('key_rotate')).toBe(true);
  });

  it('status reports the lineage table for a managed host (read-only)', async () => {
    const keysDir = join(toolDir!, 'testbox');
    mkdirSync(keysDir, { recursive: true });
    const reg: KeyRegistry = {
      version: 1,
      host: 'testbox',
      // Live convention: `active` stores the bare key id, lineage `file`
      // carries the extension — the status path must match them via
      // activeEntry(), not string equality.
      active: 'k001',
      lineage: [
        {
          file: 'k001.ed25519',
          pubBlob: 'AAAAC3NzaC1lZDI1NTE5AAAAIC+6WyyiRbYS71NQHRn3bKsF3QycpiKlgQuUbSKtWA7C',
          comment: 'control-mcp-rotate@testbox',
          createdAt: new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString(),
          status: 'active',
        },
      ],
    };
    saveRegistry('testbox', reg, toolDir!);
    const tools = capture();
    const res = await tools.get('key_rotate')!.cb({ host: 'testbox', action: 'status' });
    const text = res.content?.[0]?.text ?? '';
    expect(text).toContain('key_rotate status testbox');
    expect(text).toContain('active=k001');
    // The row-level flag must resolve through activeEntry (bare-id vs file name).
    expect(text).toContain('[active*]');
    const sc = res.structuredContent!;
    expect(sc.managed).toBe(true);
    expect(sc.active).toBe('k001'); // echoed verbatim from the registry (live convention: bare id)
    const lineage = sc.lineage as Record<string, unknown>[];
    expect(lineage).toHaveLength(1);
    expect(lineage[0].file).toBe('k001.ed25519');
    expect(lineage[0].active).toBe(true);
    expect(typeof lineage[0].ageDays).toBe('number');
  });

  it('status for a host without a registry says so honestly (managed:false)', async () => {
    const tools = capture();
    const res = await tools.get('key_rotate')!.cb({ host: 'no-such-host', action: 'status' });
    const text = res.content?.[0]?.text ?? '';
    expect(text).toContain('not under rotation management');
    expect(res.structuredContent!.managed).toBe(false);
  });
});
