// keys-ready-timeout.test.ts — integration tier: the F22 oneShotExec
// readyTimeout suite MOVED VERBATIM from test/keys.test.ts (same case title,
// same assertions). It needs a real keygen binary and a real TCP blackhole,
// and the measured quantity IS wall time, so fake timers cannot stand in —
// run with `pnpm test:integration`.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, rmSync, statSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createServer, type AddressInfo, type Server } from 'node:net';
import { fileURLToPath } from 'node:url';
import { createSshAdapters } from '../src/keys/rotate.js';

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