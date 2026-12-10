// Key-purge engine for control-mcp rotation (Task 4, T4.1).
//
// A retired key's public line stays in the remote authorized_keys for
// PURGE_AFTER_DAYS (30) so in-flight sessions on the old key are never cut.
// Purge removes that line and the local lineage files once the window passes.
//
// SEQUENCING (lead's ruling, implemented exactly): remote removal FIRST, then
// local delete. Rationale: a line gone remotely but local files present is
// recoverable (re-inject from the files); files gone while the line remains
// is a credential orphan — worse. So:
//   1. removeExact(pubBlob) on the remote file.
//      - ok            -> line gone, proceed to local delete.
//      - refused
//        no-match      -> line already absent (idempotent retry of a partial
//                         purge): treated as "gone", proceed to local delete.
//      - refused
//        file-missing  -> FAIL the entry (anomalous: no authz file at all).
//      - error / throw -> FAIL the entry (transport/PS problem).
//      A failed entry keeps its local files AND its registry row untouched
//      (stays 'retired' -> retryable).
//   2. Local delete of <file> and <file>.pub (ENOENT on either = already gone,
//      counted as success). Any OTHER delete error fails the entry with
//      localResidue: true — the remote line is gone (trust revoked) but files
//      remain; flagged loudly in the outcome and the log, registry row stays
//      'retired' so the next run retries the delete (removeExact will then
//      report no-match and the delete is attempted again). Self-healing.
//   3. Registry commit: batched — every successfully purged entry is marked
//      status 'purged' + purgedAt in ONE saveRegistry (atomic tmp+rename
//      inside state.ts). If the commit itself fails, the outcome is
//      failed/commit and the log says a retry is idempotent (remote lines are
//      gone, local deletes are ENOENT-tolerant, registry rows unchanged).
//
// NEVER touched: entries with status 'active' (the filter only selects
// 'retired'; an extra guard refuses even a corrupt active-with-purgeAt row),
// and entries already 'purged' (idempotent re-runs are no-ops).
//
// LOCK: the SAME per-host lock as rotation (<keysDir>\rotate.lock via
// rotate.ts acquireLock/releaseLock). Rotation and purge are therefore
// mutually exclusive by construction — a purge can never delete files a
// rotation is mid-swap on, and vice versa. Stale-steal semantics (10 min)
// are shared and documented in rotate.ts.
import { mkdirSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { RemoteAuthorizedKeys, type RemoteExec } from './remote.js';
import { acquireLock, releaseLock } from './rotate.js';
import { activeEntry, hostKeysDir, loadRegistry, saveRegistry, type KeyRegistry } from './state.js';

export interface PurgeHostContext {
  /** Registry host id (== keys directory name). */
  hostName: string;
  /** Absolute REMOTE path of the authorized_keys file to clean. */
  remoteAuthKeysPath: string;
  /** Keys root override (defaults to state.ts defaultKeysRoot()). */
  keysRoot?: string;
  /** Injectable clock (epoch ms) — tests pin time here. */
  now?: () => number;
}

export interface PurgeAdapters {
  /** Channel for remote authorized_keys ops (no auth-verify needed: purge
   *  only REMOVES, it never grants access). */
  exec: RemoteExec;
  /** Optional log sink; default writes "control-mcp: key purge: ..." to console.error. */
  log?(message: string): void;
}

export interface PurgeOverrides {
  /** Test seam: replace the registry writer (e.g. to simulate commit failure). */
  saveRegistryFn?: (hostName: string, reg: KeyRegistry, root?: string) => void;
}

export interface PurgeEntryResult {
  file: string;
  /** 'purged' = remote line removed + local files deleted.
   *  'already-absent' = remote line was already gone (idempotent retry) + local deleted.
   *  'failed' = entry untouched beyond what 'phase' says (see detail/localResidue). */
  result: 'purged' | 'already-absent' | 'failed';
  /** Which stage failed when result === 'failed'. */
  phase?: 'remote' | 'local';
  detail?: string;
  /** True when the remote line is confirmed gone but local files could NOT be deleted. */
  localResidue?: boolean;
}

export type PurgeOutcome =
  | { status: 'purged'; entries: PurgeEntryResult[] }
  | { status: 'partial'; entries: PurgeEntryResult[] }
  | { status: 'nothing-due' }
  | { status: 'skipped-locked'; lockPath: string }
  | { status: 'skipped-unmanaged'; reason: string }
  | { status: 'failed'; phase: 'registry' | 'lock' | 'commit'; error: string };

const msg = (e: unknown): string => (e instanceof Error ? e.message : String(e));

/** Purge retired entries whose purgeAt has passed (status='purged', files gone).
 *  Never throws; never touches active or already-purged entries. */
export function purgeDue(
  ctx: PurgeHostContext,
  adapters: PurgeAdapters,
  overrides: PurgeOverrides = {},
): Promise<PurgeOutcome> {
  return purge(ctx, adapters, false, overrides);
}

/** Purge EVERY retired entry regardless of purgeAt (operator-forced cleanup).
 *  Same guarantees as purgeDue. Deliberately NOT exposed by the key_rotate
 *  tool — the force variant is an foot-gun surface; callers that need it
 *  import this directly. */
export function purgeForce(
  ctx: PurgeHostContext,
  adapters: PurgeAdapters,
  overrides: PurgeOverrides = {},
): Promise<PurgeOutcome> {
  return purge(ctx, adapters, true, overrides);
}

async function purge(
  ctx: PurgeHostContext,
  adapters: PurgeAdapters,
  force: boolean,
  overrides: PurgeOverrides,
): Promise<PurgeOutcome> {
  const now = ctx.now ?? (() => Date.now());
  const root = ctx.keysRoot;
  const log =
    adapters.log ??
    ((m: string) => {
      console.error(`control-mcp: key purge: ${m}`);
    });
  const keysDir = hostKeysDir(ctx.hostName, root);
  const save = overrides.saveRegistryFn ?? saveRegistry;

  const collectDue = (reg: KeyRegistry): KeyRegistry['lineage'] =>
    reg.lineage.filter((e) => e.status === 'retired' && (force || (e.purgeAt !== undefined && e.purgeAt < now())));

  // -- registry gate (whole-host refusal on invalid registry) --------------
  let reg: KeyRegistry | null;
  try {
    reg = loadRegistry(ctx.hostName, root);
  } catch (e) {
    return { status: 'failed', phase: 'registry', error: msg(e) };
  }
  if (!reg) return { status: 'skipped-unmanaged', reason: 'no key registry for this host' };
  if (collectDue(reg).length === 0) return { status: 'nothing-due' };

  // -- lock (shared with rotation: mutual exclusion by construction) -------
  try {
    mkdirSync(keysDir, { recursive: true });
  } catch (e) {
    return { status: 'failed', phase: 'lock', error: msg(e) };
  }
  let lock;
  try {
    lock = acquireLock(keysDir);
  } catch (e) {
    return { status: 'failed', phase: 'lock', error: msg(e) };
  }
  if (!lock.acquired) return { status: 'skipped-locked', lockPath: lock.path };

  try {
    // Re-read under the lock: a concurrent rotator/purger may have changed
    // the lineage between the gate check and here.
    let reg2: KeyRegistry | null;
    try {
      reg2 = loadRegistry(ctx.hostName, root);
    } catch (e) {
      return { status: 'failed', phase: 'registry', error: msg(e) };
    }
    if (!reg2) return { status: 'skipped-unmanaged', reason: 'registry disappeared under lock' };
    const due = collectDue(reg2);
    if (due.length === 0) return { status: 'nothing-due' };

    // Canonical active-entry resolution (state.ts activeEntry, the matcher
    // registry.ts documents as canonical): rotate writes `active` as the bare
    // keyId ("k002") while lineage files carry the extension ("k002.ed25519"),
    // so an exact `reg2.active === entry.file` compare never fires on a
    // registry rotate itself wrote (KEYS-1) — resolve instead of compare.
    const act = activeEntry(reg2);

    const remote = new RemoteAuthorizedKeys(adapters.exec, ctx.remoteAuthKeysPath);
    const ts = now();
    const results: PurgeEntryResult[] = [];
    const purgedFiles = new Set<string>();

    for (const entry of due) {
      // Defense in depth: the filter selects 'retired' only; refuse even a
      // corrupt row that claims to be the active key.
      if (act && act.file === entry.file) {
        results.push({ file: entry.file, result: 'failed', phase: 'remote', detail: 'refusing to purge the active key' });
        log(`refused to purge ${entry.file}: it is the active key`);
        continue;
      }
      // 1. remote removal first (lead's sequencing ruling).
      let rec;
      try {
        rec = await remote.removeExact(entry.pubBlob, `purge: retired key ${entry.file} past retention`);
      } catch (e) {
        results.push({ file: entry.file, result: 'failed', phase: 'remote', detail: msg(e) });
        continue;
      }
      let alreadyAbsent = false;
      if (rec.status === 'ok') {
        // line gone — proceed
      } else if (rec.status === 'refused' && rec.reason === 'no-match') {
        // Line already absent: either a hand-clean or a retry of a previous
        // partial purge. Treat as "gone" and continue to the local delete.
        alreadyAbsent = true;
      } else {
        results.push({
          file: entry.file,
          result: 'failed',
          phase: 'remote',
          detail: `removeExact ${rec.status}${rec.reason ? ` (${rec.reason})` : ''}`,
        });
        continue; // files kept, registry row kept -> retryable
      }
      // 2. local delete (ENOENT = already gone = success; anything else = residue).
      try {
        for (const f of [entry.file, `${entry.file}.pub`]) {
          try {
            unlinkSync(join(keysDir, f));
          } catch (e) {
            if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
          }
        }
      } catch (e) {
        results.push({
          file: entry.file,
          result: 'failed',
          phase: 'local',
          detail: `remote line gone; local delete failed: ${msg(e)}`,
          localResidue: true,
        });
        log(
          `ERROR ${entry.file}: remote authorized_keys line removed but local file delete failed (${msg(e)}) — residue flagged; retry is safe (removeExact will report no-match)`,
        );
        continue; // registry row stays 'retired' -> next run retries the delete
      }
      purgedFiles.add(entry.file);
      results.push({ file: entry.file, result: alreadyAbsent ? 'already-absent' : 'purged' });
    }

    if (purgedFiles.size === 0) {
      // Every due entry failed; registry untouched by definition.
      return { status: 'partial', entries: results };
    }

    // 3. batched registry commit for the successfully purged entries.
    const nextReg: KeyRegistry = {
      ...reg2,
      lineage: reg2.lineage.map((e) =>
        purgedFiles.has(e.file) ? { ...e, status: 'purged' as const, purgedAt: ts } : e,
      ),
    };
    try {
      save(ctx.hostName, nextReg, root);
    } catch (e) {
      log(
        `registry commit failed after remote/local purge of [${[...purgedFiles].join(', ')}]: ${msg(e)} — registry unchanged; a retry is idempotent (removeExact -> no-match, local deletes ENOENT-tolerant)`,
      );
      return { status: 'failed', phase: 'commit', error: msg(e) };
    }
    return results.some((r) => r.result === 'failed')
      ? { status: 'partial', entries: results }
      : { status: 'purged', entries: results };
  } finally {
    releaseLock(keysDir, lock.token ?? '');
  }
}