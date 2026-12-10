import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  LOCK_STALE_MS,
  rotateForce,
  rotateIfNeeded,
  type RotationAdapters,
} from '../src/keys/rotate.js';
import { DAY_MS, PURGE_AFTER_DAYS, ROTATE_AFTER_DAYS, loadRegistry, saveRegistry, type KeyRegistry } from '../src/keys/state.js';
import { AUTHZ_RESULT_PREFIX, type RemoteExecResult } from '../src/keys/remote.js';

// ---------------------------------------------------------------- fakes ----

const REMOTE_PATH = 'C:\\fake-remote\\authorized_keys';
const OLD_BLOB = 'OLDBLOBAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
const OLD_LINE = `ssh-ed25519 ${OLD_BLOB} old-comment`;

/** In-memory executor mirroring src/keys/remote.ts semantics (op-tagged
 *  commands, base64 payloads, blob-only matching, refuse-on-missing). */
class FakeExec {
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

const NOW = Date.parse('2026-06-15T12:00:00Z');
let dir: string;

function setup(ageMs: number = 30 * DAY_MS): {
  root: string;
  keysDir: string;
  remote: FakeExec;
  verify: FakeVerify;
  ctx: Parameters<typeof rotateIfNeeded>[0];
  adapters: RotationAdapters;
} {
  dir = mkdtempSync(join(tmpdir(), 'ctl-rot-'));
  const root = dir;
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
  const remote = new FakeExec();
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
  if (dir) rmSync(dir, { recursive: true, force: true });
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