import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { execFileSync } from 'node:child_process';
import { createServer, type AddressInfo, type Server } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createSshAdapters } from '../src/keys/rotate.js';

const PS_SSHD_EXE =
  process.env.PS_SSHD_EXE ?? 'C:\\Projects\\local_mcp\\ps-sshd\\build\\Release\\ps-sshd.exe';

// F22 regression: createSshAdapters().exec must honor opts.readyTimeoutMs.
// The old code hardcoded 15000 in oneShotExec (verify already honored the
// option). The blackhole server below accepts TCP but never sends an SSH
// banner, so the only thing that can end the attempt is readyTimeout — with
// 800 ms configured, the result must arrive in ~1 s, not ~15 s.
describe('oneShotExec readyTimeout (F22)', () => {
  let blocker: Server;
  let port = 0;
  let dir = '';
  let keyPath = '';

  beforeAll(async () => {
    dir = mkdtempSync(join(tmpdir(), 'f22-'));
    // Real key material via ps-sshd's own keygen (ssh2's generateKeySync is
    // not available in this build); the key is only used to get PAST key
    // parsing so the handshake blackhole is what decides the timing.
    execFileSync(PS_SSHD_EXE, ['keygen', '--key-name', 'f22', '--ssh-dir', dir], {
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
    blocker.close();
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