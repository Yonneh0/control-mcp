// ssh-shell-stream.test.ts — the SSH openShell/readRemoteFile streaming
// hazard file: bounded channel opens (SSH-1), the per-stream StringDecoder
// flush on close (S7), and codepoint-boundary truncation of readRemoteFile.
// Merged from ssh-open-bounded / ssh-shell-decoder / ssh-truncation; every
// case title and comment preserved verbatim.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { EventEmitter } from 'node:events';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { Client, type SFTPWrapper, type ClientSFTPCallback } from 'ssh2';
import { openChannel, SshTransport } from '../src/transports/ssh.js';
import { ControlError } from '../src/errors.js';
import type { ResolvedHost } from '../src/hosts/store.js';
// SSH-1: bounded opens. The client-death guards inside exec() only attach
// from INSIDE the open callback, so a half-dead pooled client (TCP up, channel
// open never acked — wedged sshd, post-establishment NAT blackhole) would
// otherwise hang the caller forever. openChannel bounds that window with an
// outer deadline and its own death guards, classifying every exit as a
// PRE-SPAWN transport failure — never a mid-command connection loss. Driven
// with fake EventEmitter clients: no socket, no live host, deterministic (the
// deadline paths inject short timeouts).

class FakeClient extends EventEmitter {
  destroyed = 0;
  destroy(): void {
    this.destroyed++;
  }
}

const fake = (): FakeClient => new FakeClient();
const asClient = (f: FakeClient): Client => f as unknown as Client;

describe('openChannel (SSH-1 bounded opens)', () => {
  it('resolves when the open callback fires, and removes its own listeners', () => {
    const f = fake();
    const seen: Array<[Error | null, unknown]> = [];
    openChannel(asClient(f), (cb) => cb(null, 'CHANNEL'), (err, val) => seen.push([err, val]));
    expect(seen).toEqual([[null, 'CHANNEL']]);
    expect(f.listenerCount('error')).toBe(0);
    expect(f.listenerCount('close')).toBe(0);
    expect(f.destroyed).toBe(0);
  });

  it('deadline expiry settles as TIMEOUT with a pre-spawn message, destroys the client, detaches', async () => {
    const f = fake();
    let seen: [Error | null, unknown] | undefined;
    openChannel<string>(asClient(f), () => { /* blackhole: never acks */ }, (err, val) => {
      seen = [err, val];
    }, 25);
    await new Promise((r) => setTimeout(r, 100));
    expect(seen).toBeDefined();
    const err = seen?.[0];
    expect(err).toBeInstanceOf(ControlError);
    expect((err as ControlError).code).toBe('TIMEOUT');
    expect((err as ControlError).message).toContain('No remote process was started');
    expect((err as ControlError).message).toContain('pre-spawn');
    expect((err as ControlError).hint).toBeTruthy();
    expect(f.destroyed).toBe(1);
    expect(f.listenerCount('error')).toBe(0);
    expect(f.listenerCount('close')).toBe(0);
  });

  it('client error during the open window settles once as HOST_UNREACHABLE; a late ack cannot settle twice', () => {
    const f = fake();
    const errs: Array<Error | null> = [];
    let ack: ((err: Error | null, val: string) => void) | undefined;
    openChannel<string>(asClient(f), (cb) => {
      ack = cb;
    }, (err) => {
      errs.push(err);
    });
    f.emit('error', new Error('socket reset'));
    expect(errs).toHaveLength(1);
    expect(errs[0]).toBeInstanceOf(ControlError);
    expect((errs[0] as ControlError).code).toBe('HOST_UNREACHABLE');
    expect((errs[0] as ControlError).message).toContain('pre-spawn');
    ack?.(null, 'too late');
    expect(errs).toHaveLength(1);
    expect(f.listenerCount('error')).toBe(0);
  });

  it('client close during the open window settles as HOST_UNREACHABLE (pre-spawn)', () => {
    const f = fake();
    const errs: Array<Error | null> = [];
    openChannel<string>(asClient(f), () => { /* never acks */ }, (err) => {
      errs.push(err);
    });
    f.emit('close');
    expect(errs).toHaveLength(1);
    expect(errs[0]).toBeInstanceOf(ControlError);
    expect((errs[0] as ControlError).code).toBe('HOST_UNREACHABLE');
    expect((errs[0] as ControlError).message).toContain('pre-spawn');
  });

  it('an error from the open callback itself is mapped and settles once (deadline cannot re-fire)', async () => {
    const f = fake();
    const errs: Array<Error | null> = [];
    let ack: ((err: Error | null, val: string) => void) | undefined;
    openChannel<string>(asClient(f), (cb) => {
      ack = cb;
    }, (err) => {
      errs.push(err);
    }, 30);
    ack?.(new Error('channel open failed'), undefined as never);
    expect(errs).toHaveLength(1);
    expect(errs[0]).toBeInstanceOf(ControlError); // mapAuthError contract
    await new Promise((r) => setTimeout(r, 60)); // past the 30ms deadline
    expect(errs).toHaveLength(1); // settled once; the deadline path is suppressed
  });
});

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

// Transport-level pin: readRemoteFile's bounded read must cut at a UTF-8
// codepoint boundary, never mid-sequence. This is the fix site for the phantom
// U+FFFD measured by file_read maxBytes=179 on a file of € (184+ bytes):
// the old `subarray(0, maxBytes)` kept a partial euro sign, which decoded to
// U+FFFD and was presented as file content.
//
// Driven through the real SshTransport.readRemoteFile with a fake sftp stream
// (same Client.prototype spy pattern as test/ssh-exec-blackhole.test.ts), so
// the assertion covers the production code path, not a reimplementation.

const euro = Buffer.from('€', 'utf8'); // E2 82 AC

function hostWith(keyPath: string): ResolvedHost {
  return {
    name: 'trunc-host',
    address: '192.0.2.78',
    alternateAddresses: [],
    os: 'linux',
    ssh: { port: 22, user: 'u', privateKeyPath: keyPath },
  } as unknown as ResolvedHost;
}

describe('readRemoteFile truncates on a codepoint boundary', () => {
  let dir: string;
  let keyPath: string;

  function fakeSftpWith(chunks: Buffer[]): { sftp: object; totalBytes: number } {
    const totalBytes = chunks.reduce((n, c) => n + c.length, 0);
    const sftp = {
      createReadStream: (_path: string) => Readable.from(chunks),
      end: () => {},
    };
    return { sftp, totalBytes };
  }

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-trunc-'));
    keyPath = join(dir, 'k.ed25519');
    writeFileSync(keyPath, 'not-a-real-key\n', 'utf8');
    vi.spyOn(Client.prototype, 'connect').mockImplementation(function (this: Client) {
      this.emit('ready');
      return this;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  function withSftp(sftp: object): SshTransport {
    vi.spyOn(Client.prototype, 'sftp').mockImplementation(function (
      this: Client,
      cb: ClientSFTPCallback,
    ) {
      setImmediate(() => cb(undefined, sftp as unknown as SFTPWrapper));
      return this;
    });
    return new SshTransport();
  }

  it('drops the straddling character whole instead of leaving a phantom U+FFFD', async () => {
    // 62 euros = 186 bytes, streamed in awkward 7-byte chunks so the cut can
    // land anywhere, including mid-sequence.
    const chunks: Buffer[] = [];
    const all = Buffer.concat(Array(62).fill(euro));
    for (let i = 0; i < all.length; i += 7) chunks.push(all.subarray(i, Math.min(i + 7, all.length)));
    const { sftp } = fakeSftpWith(chunks);
    const t = withSftp(sftp);
    const r = await t.readRemoteFile(hostWith(keyPath), '192.0.2.78', '/tmp/euro.bin', { maxBytes: 179 });
    expect(r.truncated).toBe(true);
    // 59 whole euros = 177 bytes; the 60th straddles and must be dropped whole.
    expect(r.buffer.length).toBe(177);
    expect(() => new TextDecoder('utf-8', { fatal: true }).decode(r.buffer)).not.toThrow();
    expect(r.buffer.toString('utf8')).not.toContain('\uFFFD');
    expect(r.buffer.toString('utf8')).toBe('€'.repeat(59));
  });

  it('single-chunk overflow cuts at the same boundary', async () => {
    const all = Buffer.concat(Array(62).fill(euro)); // one 186-byte chunk
    const { sftp } = fakeSftpWith([all]);
    const t = withSftp(sftp);
    const r = await t.readRemoteFile(hostWith(keyPath), '192.0.2.78', '/tmp/euro.bin', { maxBytes: 100 });
    expect(r.truncated).toBe(true);
    // 100 / 3 = 33 whole euros = 99 bytes.
    expect(r.buffer.length).toBe(99);
    expect(r.buffer.toString('utf8')).toBe('€'.repeat(33));
  });

  it('keeps a cut that lands exactly on a boundary', async () => {
    const all = Buffer.concat(Array(59).fill(euro)); // 177 bytes exactly
    const { sftp } = fakeSftpWith([all]);
    const t = withSftp(sftp);
    const r = await t.readRemoteFile(hostWith(keyPath), '192.0.2.78', '/tmp/euro.bin', { maxBytes: 177 });
    expect(r.truncated).toBe(false); // len 177 is not > 177
    expect(r.buffer.length).toBe(177);
    expect(r.buffer.toString('utf8')).toBe('€'.repeat(59));
  });

  it('leaves whole files and ASCII untouched', async () => {
    const { sftp } = fakeSftpWith([Buffer.from('hello world\n', 'utf8')]);
    const t = withSftp(sftp);
    const r = await t.readRemoteFile(hostWith(keyPath), '192.0.2.78', '/tmp/x.txt', { maxBytes: 1024 });
    expect(r.truncated).toBe(false);
    expect(r.buffer.toString('utf8')).toBe('hello world\n');
  });
});
