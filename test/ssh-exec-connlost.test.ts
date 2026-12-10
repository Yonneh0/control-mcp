import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SshTransport } from '../src/transports/ssh.js';
import type { ResolvedHost } from '../src/hosts/store.js';

// S2/F2 regression (audit cycle 1): a connection that dies mid-command must
// surface as a structured connectionLost result with the partial output that
// arrived — never a normal-looking completion, never a silent hang until the
// timeout fires. Runs against an ISOLATED ps-sshd instance on :2225 with a
// throwaway state dir; production (:2222) is never touched by this test.

const EXE = process.env.PS_SSHD_EXE ?? 'C:\\Projects\\local_mcp\\ps-sshd\\build\\Release\\ps-sshd.exe';
const PORT = 2225;
const SERVER_AVAILABLE = existsSync(EXE);
if (!SERVER_AVAILABLE) {
  console.warn(`ssh-exec-connlost: ps-sshd binary not found at ${EXE} — suite skipped (set PS_SSHD_EXE)`);
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function tryPort(): Promise<boolean> {
  return new Promise((resolve) => {
    const s = createConnection(PORT, '127.0.0.1');
    s.once('connect', () => {
      s.destroy();
      resolve(true);
    });
    s.once('error', () => {
      s.destroy();
      resolve(false);
    });
  });
}

describe.skipIf(!SERVER_AVAILABLE)('exec connection-loss (S2/F2, isolated :2225)', () => {
  let stateDir = '';
  let sshDir = '';
  let privPath = '';
  let serve: ChildProcess | null = null;
  const transport = new SshTransport();

  beforeAll(async () => {
    stateDir = mkdtempSync(join(tmpdir(), 'cmcp-t10-state-'));
    sshDir = mkdtempSync(join(tmpdir(), 'cmcp-t10-keys-'));
    execFileSync(EXE, ['keygen', '--host', '--state-dir', stateDir], { stdio: 'ignore' });
    execFileSync(EXE, ['keygen', '--key-name', 't10', '--ssh-dir', sshDir], { stdio: 'ignore' });
    privPath = join(sshDir, 't10');
    const pub = readFileSync(privPath + '.pub', 'utf8').trim();
    writeFileSync(join(stateDir, 'authorized_keys'), pub + '\n');
    serve = spawn(EXE, ['serve', '--port', String(PORT), '--state-dir', stateDir], {
      stdio: 'ignore',
    });
    const deadline = Date.now() + 15_000;
    while (Date.now() < deadline) {
      if (await tryPort()) return;
      await sleep(150);
    }
    throw new Error(`isolated ps-sshd never listened on :${PORT} (port taken? see spawn)`);
  }, 30_000);

  afterAll(() => {
    transport.closeAll();
    try {
      serve?.kill();
    } catch {
      /* already gone */
    }
    for (const d of [stateDir, sshDir]) {
      try {
        rmSync(d, { recursive: true, force: true });
      } catch {
        /* best effort */
      }
    }
  });

  it('connection destroyed mid-command => structured connectionLost, partial output kept, early', async () => {
    const host = {
      name: 't10-connlost',
      address: '127.0.0.1',
      alternateAddresses: [],
      os: 'windows',
      ssh: { user: 'e2e-test', port: PORT, privateKeyPath: privPath },
    } as unknown as ResolvedHost;
    const client = await transport.getConnection(host, '127.0.0.1');
    // Emits a line every 50 ms for ~10 s: plenty of output to lose, and the
    // command is still running when we pull the connection out from under it.
    // timeoutMs (8 s) is LONGER than the kill point so a timeout can never be
    // what settles this — only connection-loss handling can.
    const running = transport.exec(
      host,
      '127.0.0.1',
      '1..200 | %{ Write-Output ("line" + $_); Start-Sleep -Milliseconds 50 }',
      { timeoutMs: 8000 },
    );
    await sleep(1500);
    client.destroy(); // simulate the network dying under the command
    const t0 = Date.now();
    const res = await running;
    const elapsed = Date.now() - t0;
    expect(res.connectionLost).toBe(true);
    expect(res.timedOut).toBe(false);
    expect(res.code).toBeNull();
    // ps-sshd's exec mode collects output until the command exits (server.cpp
    // exec_worker), so nothing has gone on the wire at kill time — the result
    // must preserve exactly that (empty), never invent output, and must carry
    // the explicit loss note.
    expect(res.stdout).toBe('');
    expect(res.stderr).toContain('connection lost mid-command');
    expect(elapsed).toBeLessThan(5000); // early fail, not the 8 s deadline
  }, 30_000);
});