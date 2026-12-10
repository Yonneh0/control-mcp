// Transport-level pin: readRemoteFile's bounded read must cut at a UTF-8
// codepoint boundary, never mid-sequence. This is the fix site for the phantom
// U+FFFD measured by file_read maxBytes=179 on a file of € (184+ bytes):
// the old `subarray(0, maxBytes)` kept a partial euro sign, which decoded to
// U+FFFD and was presented as file content.
//
// Driven through the real SshTransport.readRemoteFile with a fake sftp stream
// (same Client.prototype spy pattern as test/ssh-exec-blackhole.test.ts), so
// the assertion covers the production code path, not a reimplementation.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { Client, type SFTPWrapper } from 'ssh2';
import type { ClientSFTPCallback } from 'ssh2';
import { SshTransport } from '../src/transports/ssh.js';
import type { ResolvedHost } from '../src/hosts/store.js';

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