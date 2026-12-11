// ssh-connlost.test.ts — integration tier: the S2/F2 connection-death suite
// MOVED VERBATIM from test/ssh-channel-death.test.ts (same case title, same
// assertions). It runs against an ISOLATED ps-sshd instance on :2225 with a
// throwaway state dir; production (:2222) is never touched by this test.
// Real-server tests belong out of the fast inner loop — run with
// `pnpm test:integration`.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawn, type ChildProcess } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, statSync, rmSync } from 'node:fs';
import { createConnection } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SshTransport } from '../src/transports/ssh.js';
import type { ResolvedHost } from '../src/hosts/store.js';

// ps-sshd binary resolution (cycle-4 A2): env override first, then the
// in-tree checkout, then the deployed service binary. Never one hard-coded
// path that rots on move: every candidate is named in the skip warning.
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
const PORT = 2225;
// Reachable only when SERVER_AVAILABLE is true (the suite is skipped then);
// keeps the type simple without assertions at each use site.
const EXE_PATH: string = EXE ?? EXE_CANDIDATES[0];
if (!SERVER_AVAILABLE) {
  console.warn(
    `ssh-exec-connlost: no ps-sshd binary found — tried, in order:\n  ${EXE_CANDIDATES.join('\n  ')}\nsuite skipped (set PS_SSHD_EXE, or build src/ps-sshd)`,
  );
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
    execFileSync(EXE_PATH, ['keygen', '--host', '--state-dir', stateDir], { stdio: 'ignore' });
    execFileSync(EXE_PATH, ['keygen', '--key-name', 't10', '--ssh-dir', sshDir], { stdio: 'ignore' });
    privPath = join(sshDir, 't10');
    const pub = readFileSync(privPath + '.pub', 'utf8').trim();
    writeFileSync(join(stateDir, 'authorized_keys'), pub + '\n');
    // Loopback-only bind: the isolated instance must never listen on all
    // interfaces, not even briefly (cycle-4 lead constraint — production is
    // 0.0.0.0:2222 and this test must not resemble it).
    serve = spawn(EXE_PATH, ['serve', '--bind', '127.0.0.1', '--port', String(PORT), '--state-dir', stateDir], {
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