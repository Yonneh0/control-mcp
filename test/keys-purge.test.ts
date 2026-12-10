import { describe, it, expect, afterEach } from 'vitest';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { purgeDue, purgeForce, type PurgeHostContext } from '../src/keys/purge.js';
import { DAY_MS, saveRegistry, type KeyRegistry, type KeyLineageEntry } from '../src/keys/state.js';
import { AUTHZ_RESULT_PREFIX, type RemoteExecResult } from '../src/keys/remote.js';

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