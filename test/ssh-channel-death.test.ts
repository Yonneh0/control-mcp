// ssh-channel-death.test.ts — the SSH connection-death hazard file: a channel
// open that is never acked (blackhole), a connection destroyed mid-command
// (connectionLost), and two concurrent first-opens racing (SSH-2). Merged from
// ssh-exec-blackhole / ssh-exec-connlost / ssh-getconn-race; every case title
// and comment preserved verbatim — except the S2/F2 connection-loss suite,
// which needs a real ps-sshd server process and now lives in
// test-integration/ssh-connlost.test.ts (moved verbatim, same title).
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from 'ssh2';
import { SshTransport } from '../src/transports/ssh.js';
import { ControlError } from '../src/errors.js';
import type { ResolvedHost } from '../src/hosts/store.js';
// Cycle-8 pin (SSH-1, exec level): the bounded-open guarantee must hold when
// driven through transport.exec(), not only in openChannel's unit tests. A
// half-dead pooled client - handshake finished, but the channel open is never
// acked (wedged sshd, post-establishment NAT blackhole) - must reject exec()
// with the pre-spawn TIMEOUT ControlError from openChannel's deadline. It must
// never hang the caller, and never masquerade as a mid-command connectionLost
// result (exec resolves ConnectResults; a blackholed open REJECTS).
//
// The open deadline is fixed at CHANNEL_OPEN_TIMEOUT_MS (15s); fake timers
// fast-forward it so this pin costs milliseconds, not a real 15s wait.

describe('exec through a blackholed channel open (SSH-1, exec level)', () => {
  let dir: string;
  let keyPath: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-blackhole-'));
    keyPath = join(dir, 'k.ed25519');
    writeFileSync(keyPath, 'not-a-real-key\n', 'utf8');
    vi.useFakeTimers();
    // The handshake "succeeds" (the client enters the pool as live), then every
    // channel open is a blackhole: client.exec never invokes its callback.
    vi.spyOn(Client.prototype, 'connect').mockImplementation(function (this: Client) {
      this.emit('ready');
      return this; // ssh2's connect is fluent; the return is ignored here
    });
    vi.spyOn(Client.prototype, 'exec').mockImplementation(function (this: Client) {
      /* never acks: the wedged-sshd shape */
      return this;
    });
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  it('rejects with the pre-spawn TIMEOUT ControlError, not a hang or a fake connectionLost', async () => {
    const destroySpy = vi.spyOn(Client.prototype, 'destroy');
    const t = new SshTransport();
    const host = {
      name: 'blackhole-host',
      address: '192.0.2.77',
      alternateAddresses: [],
      os: 'windows',
      // NOT under any keys root: isRotationManaged is false, so getConnection
      // goes straight to open - the rotation seam is irrelevant here.
      ssh: { port: 22, user: 'u', privateKeyPath: keyPath },
    } as unknown as ResolvedHost;

    // timeoutMs far beyond the 15s open deadline: only openChannel's guard can
    // fire, so a TIMEOUT verdict can only come from the blackhole path.
    const pending = t.exec(host, '192.0.2.77', 'whoami', { timeoutMs: 600_000 });
    let settled: { ok: boolean; value?: unknown; err?: unknown } = { ok: false };
    const done = pending.then(
      (value) => {
        settled = { ok: true, value };
      },
      (err: unknown) => {
        settled = { ok: false, err };
      },
    );
    await vi.advanceTimersByTimeAsync(15_100);
    await done;

    expect(settled.ok, 'a blackholed open must reject, never resolve').toBe(false);
    const err = settled.err as ControlError;
    expect(err).toBeInstanceOf(ControlError);
    expect(err.code).toBe('TIMEOUT');
    expect(err.message).toContain('pre-spawn');
    expect(err.message).toContain('No remote process was started');
    expect(err.hint).toBeTruthy();
    expect(err.detail).toMatchObject({ phase: 'channel-open-timeout' });
    // The deadline path destroyed the dead client (openChannel contract), and
    // nothing else did: exactly one destroy, from the guard itself.
    expect(destroySpy).toHaveBeenCalledTimes(1);
  });
});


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
