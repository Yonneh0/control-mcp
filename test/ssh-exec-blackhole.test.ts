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
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from 'ssh2';
import { SshTransport } from '../src/transports/ssh.js';
import { ControlError } from '../src/errors.js';
import type { ResolvedHost } from '../src/hosts/store.js';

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