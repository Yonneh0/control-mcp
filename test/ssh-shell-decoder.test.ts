// S7 pin: the per-stream StringDecoder in openShell must FLUSH on channel
// close. A stream that ends mid-multibyte-sequence otherwise drops the held
// bytes silently ("better than a phantom, still a loss" — lead's wording).
// After the fix, StringDecoder.end() surfaces the incomplete tail as U+FFFD,
// which the sanitizer layer labels as undecodable bytes; here we pin that the
// remainder reaches the session buffer instead of vanishing.
//
// Fake-channel pattern follows test/ssh-exec-blackhole.test.ts: mocked
// Client.prototype.connect (emits 'ready') + Client.prototype.shell (hands
// back an EventEmitter fake with a .stderr twin). openShell's 1500ms banner
// wait is fast-forwarded with fake timers.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client } from 'ssh2';
import { SshTransport } from '../src/transports/ssh.js';
import type { ResolvedHost } from '../src/hosts/store.js';

type FakeChannel = EventEmitter & { stderr: EventEmitter };

function makeHost(keyPath: string): ResolvedHost {
  return {
    name: 'decoder-host',
    address: '192.0.2.88',
    alternateAddresses: [],
    os: 'linux',
    ssh: { port: 22, user: 'u', privateKeyPath: keyPath },
  } as unknown as ResolvedHost;
}

describe('openShell decoder flush (S7)', () => {
  let dir: string;
  let keyPath: string;
  let channel: FakeChannel;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-decoder-'));
    keyPath = join(dir, 'k.ed25519');
    writeFileSync(keyPath, 'not-a-real-key\n', 'utf8');
    vi.useFakeTimers();
    vi.spyOn(Client.prototype, 'connect').mockImplementation(function (this: Client) {
      this.emit('ready');
      return this;
    });
    channel = Object.assign(new EventEmitter(), { stderr: new EventEmitter() }) as FakeChannel;
    // openShell calls client.shell(opts, cb); shell is overloaded in ssh2's
    // typings and spyOn resolves to the single-argument overload, so the
    // implementation is cast and locates the callback among its arguments.
    const shellImpl = (...args: unknown[]) => {
      const cb = args.find((a) => typeof a === 'function') as
        | ((err?: Error, ch?: unknown) => void)
        | undefined;
      queueMicrotask(() => cb?.(undefined, channel));
      return channel;
    };
    vi.spyOn(Client.prototype, 'shell').mockImplementation(
      shellImpl as unknown as typeof Client.prototype.shell,
    );
  });

  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  async function openSession(): Promise<{ buffer: () => string }> {
    const t = new SshTransport();
    const pending = t.openShell(makeHost(keyPath), '192.0.2.88');
    await vi.advanceTimersByTimeAsync(1600); // past the 1500ms banner wait
    const session = await pending;
    return { buffer: () => session.buffer };
  }

  it('flushes a partial multibyte sequence held at channel close (red before the fix: dropped silently)', async () => {
    const s = await openSession();
    // 'A' then the FIRST TWO bytes of a 3-byte euro sign; stream ends mid-sequence.
    channel.emit('data', Buffer.from([0x41, 0xe2, 0x82]));
    channel.emit('close');
    const buf = s.buffer();
    expect(buf.startsWith('A')).toBe(true);
    // The held bytes must surface as the undecodable-tail marker, not vanish.
    expect(buf).toContain('\uFFFD');
  });

  it('a complete multibyte sequence needs no flush and stays clean', async () => {
    const s = await openSession();
    channel.emit('data', Buffer.from('€ complete', 'utf8'));
    channel.emit('close');
    const buf = s.buffer();
    expect(buf).toContain('€ complete');
    expect(buf).not.toContain('\uFFFD');
  });

  it('stderr stream is flushed too', async () => {
    const s = await openSession();
    channel.stderr.emit('data', Buffer.from([0xe2, 0x82])); // mid-€ on stderr
    channel.emit('close');
    expect(s.buffer()).toContain('\uFFFD');
  });
});