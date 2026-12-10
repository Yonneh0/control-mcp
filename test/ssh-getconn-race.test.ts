// SSH-2 regression (cycle-8): two concurrent first-connections for the same
// key must share ONE in-flight open, so a failure settles both callers with the
// SAME error object and the client is opened exactly once. The old shape awaited
// key rotation before registering the in-flight promise: two callers could both
// miss the cache, both rotate, and both open - the loser's client orphaned
// (socket open, never closed, unreachable for reuse).
//
// Previously claimed "not deterministically testable" on the theory that the
// suspension window needed slow real I/O. That claim was wrong: the rotation
// seam completes without touching the network when the active key is young
// (skipped-young), and the client open is spy-able. This test retires the claim.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from 'ssh2';
import { SshTransport } from '../src/transports/ssh.js';
import type { ResolvedHost } from '../src/hosts/store.js';

describe('getConnection concurrent-open race (SSH-2)', () => {
  let root: string;
  let prevKeysDir: string | undefined;
  let connectSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'ctl-race-'));
    prevKeysDir = process.env.CONTROL_MCP_KEYS_DIR;
    process.env.CONTROL_MCP_KEYS_DIR = root;
    // A rotation-managed host: the private key lives under <root>/testhost/
    // and the registry marks the active key fresh (createdAt = now), so the
    // rotate-before-open check completes as skipped-young without any network.
    const hostDir = join(root, 'testhost');
    mkdirSync(hostDir, { recursive: true });
    writeFileSync(join(hostDir, 'k001.ed25519'), 'not-a-real-key\n', 'utf8');
    writeFileSync(
      join(hostDir, 'registry.json'),
      JSON.stringify({
        version: 1,
        host: 'testhost',
        active: 'k001',
        lineage: [
          {
            file: 'k001.ed25519',
            pubBlob: 'AAAAC3NzaC1lZDI1NTE5AAAAI',
            comment: 'control-mcp-rotate@testhost',
            createdAt: new Date().toISOString(),
            status: 'active',
          },
        ],
      }),
      'utf8',
    );
    connectSpy = vi
      .spyOn(Client.prototype, 'connect')
      .mockImplementation(function (this: Client) {
        // Fail the handshake the way a refused port does; openConnectionInner
        // has already armed its error listener when connect is called.
        this.emit('error', new Error('connect ECONNREFUSED 192.0.2.77:22'));
        return this; // ssh2's connect is fluent; the return is ignored here
      });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    if (prevKeysDir === undefined) delete process.env.CONTROL_MCP_KEYS_DIR;
    else process.env.CONTROL_MCP_KEYS_DIR = prevKeysDir;
    rmSync(root, { recursive: true, force: true });
  });

  function makeHost(): ResolvedHost {
    return {
      name: 'testhost',
      address: '192.0.2.77',
      alternateAddresses: [],
      os: 'windows',
      ssh: { port: 22, user: 'u', privateKeyPath: join(root, 'testhost', 'k001.ed25519') },
    } as unknown as ResolvedHost;
  }

  it('two concurrent first-connects share one open: identical rejection, connect called once', async () => {
    const t = new SshTransport();
    const h = makeHost();
    const results = await Promise.allSettled([
      t.getConnection(h, '192.0.2.77'),
      t.getConnection(h, '192.0.2.77'),
    ]);
    expect(results[0].status).toBe('rejected');
    expect(results[1].status).toBe('rejected');
    // Both callers awaited the SAME in-flight promise: one error object, not
    // two independently-built ones (the pre-fix shape produced two).
    expect((results[0] as PromiseRejectedResult).reason).toBe(
      (results[1] as PromiseRejectedResult).reason,
    );
    // Exactly one client was opened - the loser was never orphaned. The pre-fix
    // shape opened twice (both callers missed the cache before the set landed).
    expect(connectSpy).toHaveBeenCalledTimes(1);
    t.closeAll();
  });
});