import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

// Domain 1: UTF-8 and newline integrity at the tool boundary. Every fixture is
// built from a Buffer of raw bytes so the test file itself can never be
// normalised by an editor or git (the cp1252 fixture `63 61 66 e9 3f 0a` is
// the exact shape measured on um780, where file_patch turned `e9` into
// `ef bf bd` — permanent corruption of bytes the edit never touched).

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

interface WriteCall {
  path: string;
  buf: Buffer;
  opts?: { append?: boolean };
}

let dir: string | undefined;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let writes: WriteCall[];
let readImpl: (path: string, opts: { maxBytes: number }) => Promise<{ buffer: Buffer; truncated: boolean; size: number }>;
let statImpl: (path: string) => Promise<{ size: number; isDirectory: boolean; mtime: number } | null>;

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';

const CP1252_FIXTURE = Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x3f, 0x0a]); // caf? + LF, ? = 0xe9
const BOM_FIXTURE = Buffer.from([0xef, 0xbb, 0xbf, 0x68, 0x69, 0x0a]); // BOM + "hi\n"

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-enc-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  writes = [];
  readImpl = async () => ({ buffer: Buffer.alloc(0), truncated: false, size: 0 });
  statImpl = async () => null;
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async () => {
      throw new Error('stub ssh must not be called by file_* tools');
    },
    readRemoteFile: async (_h: unknown, _addr: string, path: string, opts: { maxBytes: number }) =>
      readImpl(path, opts),
    writeRemoteFile: async (_h: unknown, _addr: string, path: string, buf: Buffer, opts?: { append?: boolean }) => {
      writes.push({ path, buf, opts });
      return { bytes: buf.length };
    },
    statRemote: async (_h: unknown, _addr: string, path: string) => statImpl(path),
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  if (dir) rmSync(dir, { recursive: true, force: true });
});

async function seed(): Promise<void> {
  await tools.get('host_remember')!.cb({ name: 'box', address: '192.0.2.10', os: 'linux' });
}

describe('file_read: UTF-8 validity gate', () => {
  it('refuses invalid UTF-8 instead of showing U+FFFD as content', async () => {
    await seed();
    readImpl = async () => ({ buffer: CP1252_FIXTURE, truncated: false, size: 6 });
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/cp1252.txt' });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/not valid UTF-8/i);
    // The hint must point at the byte-exact path.
    expect(text(r)).toContain('file_download');
    const sc = r.structuredContent as { code?: string };
    expect(sc.code).toBe('BAD_ARGS');
    // No replacement characters anywhere in the result.
    expect(text(r)).not.toContain('\uFFFD');
  });

  it('keeps the NUL gate separate: a NUL-bearing file is still "looks binary"', async () => {
    await seed();
    // NUL is VALID UTF-8, so this exercises the binary gate, not the encode gate.
    readImpl = async () => ({ buffer: Buffer.from([0x61, 0x00, 0xff, 0x62]), truncated: false, size: 4 });
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/bin' });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/binary/i);
  });

  it('refuses invalid UTF-8 for file_patch and writes NOTHING', async () => {
    await seed();
    readImpl = async () => ({ buffer: CP1252_FIXTURE, truncated: false, size: 6 });
    const r = await tools
      .get('file_patch')!
      .cb({ host: 'box', remotePath: '/tmp/cp1252.txt', edits: [{ oldString: 'caf', newString: 'CAF' }] });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/not valid UTF-8/i);
    expect(text(r)).toContain('file_download');
    expect(writes.length, 'a refused patch must never write').toBe(0);
  });
});

describe('file_read: line-ending and BOM disclosure', () => {
  it('reports crlf and shows lines without the \\r', async () => {
    await seed();
    readImpl = async () => ({ buffer: Buffer.from('alpha\r\nbeta\r\n', 'utf8'), truncated: false, size: 11 });
    // offset/limit are passed explicitly: calling the handler directly bypasses
    // zod defaults, and sliceLines keeps the trailing empty line a trailing
    // newline produces (the "what editors show" convention).
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/crlf.txt', offset: 1, limit: 100 });
    expect(r.structuredContent?.lineEnding).toBe('crlf');
    expect(r.structuredContent?.bom).toBe(false);
    expect(text(r)).toMatch(/crlf/);
    // Displayed lines must not carry a stray \r (sliceLines strips it) ...
    const lines = r.structuredContent?.lines as string[];
    expect(lines).toEqual(['alpha', 'beta', '']);
    // ... but the disclosure must be present precisely because it is stripped.
    expect(text(r)).not.toMatch(/\r/);
  });

  it('reports lf, none, and mixed', async () => {
    await seed();
    const cases: Array<[Buffer, string]> = [
      [Buffer.from('a\nb\n', 'utf8'), 'lf'],
      [Buffer.from('no newline', 'utf8'), 'none'],
      [Buffer.from('a\r\nb\n', 'utf8'), 'mixed'],
    ];
    for (const [buf, expected] of cases) {
      readImpl = async () => ({ buffer: buf, truncated: false, size: buf.length });
      const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/f' });
      expect(r.structuredContent?.lineEnding, `for ${JSON.stringify(buf.toString('hex'))}`).toBe(expected);
    }
  });

  it('reports and strips a UTF-8 BOM', async () => {
    await seed();
    readImpl = async () => ({ buffer: BOM_FIXTURE, truncated: false, size: BOM_FIXTURE.length });
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/bom.txt' });
    expect(r.structuredContent?.bom).toBe(true);
    expect(text(r)).not.toContain('\uFEFF');
    const lines = r.structuredContent?.lines as string[];
    expect(lines[0]).toBe('hi');
  });
});

describe('file_read: truncation on a codepoint boundary', () => {
  it('never returns a phantom U+FFFD from a split multibyte sequence and reports actual bytes', async () => {
    await seed();
    // 62 × € = 186 bytes. The fixed transport cuts at maxBytes=179 → 177
    // (59 whole euros); that transport behaviour is pinned separately in
    // test/ssh-truncation.test.ts. Here the tool side is pinned: a clean
    // display and an honest byte count for the bytes it actually got.
    const euro = Buffer.from('€', 'utf8');
    const buf = Buffer.concat(Array(62).fill(euro));
    readImpl = async () => ({ buffer: buf.subarray(0, 177), truncated: true, size: buf.length });
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/euro.bin', maxBytes: 179 });
    expect(text(r)).not.toContain('\uFFFD');
    const sc = r.structuredContent as { bytesRead?: number };
    expect(sc.bytesRead).toBe(177);
    // The 59 whole euros survive; the 60th was dropped whole by the transport.
    const lines = r.structuredContent?.lines as string[];
    expect(lines[0]).toBe('€'.repeat(59));
    // The truncation note reports the actual byte count, not a guess.
    expect(text(r)).toContain('177 bytes');
  });
});

describe('file_patch: byte-exact write-back accounting', () => {
  it('reports bytesWritten in BYTES, not UTF-16 code units', async () => {
    await seed();
    readImpl = async () => ({ buffer: Buffer.from('x\n', 'utf8'), truncated: false, size: 2 });
    const r = await tools
      .get('file_patch')!
      .cb({ host: 'box', remotePath: '/tmp/x.txt', edits: [{ oldString: 'x', newString: 'é' }] });
    expect(r.isError).toBeUndefined();
    // newText is 'é\n' = 3 UTF-8 bytes but 2 UTF-16 code units.
    expect((r.structuredContent as { bytesWritten?: number }).bytesWritten).toBe(3);
    expect(writes[0].buf.toString('utf8')).toBe('é\n');
  });

  it('preserves a UTF-8 BOM on write-back', async () => {
    await seed();
    readImpl = async () => ({ buffer: BOM_FIXTURE, truncated: false, size: BOM_FIXTURE.length });
    const r = await tools
      .get('file_patch')!
      .cb({ host: 'box', remotePath: '/tmp/bom.txt', edits: [{ oldString: 'hi', newString: 'ho' }] });
    expect(r.isError).toBeUndefined();
    const written = writes[0].buf;
    expect(written.subarray(0, 3)).toEqual(Buffer.from([0xef, 0xbb, 0xbf]));
    expect(written.toString('utf8')).toBe('\uFEFFho\n');
    expect((r.structuredContent as { bomPreserved?: boolean }).bomPreserved).toBe(true);
  });

  it('mentions line endings when an LF oldString cannot match a CRLF file', async () => {
    await seed();
    readImpl = async () => ({ buffer: Buffer.from('line1\r\nline2\r\n', 'utf8'), truncated: false, size: 14 });
    const r = await tools
      .get('file_patch')!
      .cb({ host: 'box', remotePath: '/tmp/crlf.txt', edits: [{ oldString: 'line1\nline2', newString: 'X' }] });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/CRLF|line ending/i);
  });

  it('does NOT add the CRLF diagnosis when the file is LF (no false hint)', async () => {
    await seed();
    readImpl = async () => ({ buffer: Buffer.from('line1\nline2\n', 'utf8'), truncated: false, size: 13 });
    const r = await tools
      .get('file_patch')!
      .cb({ host: 'box', remotePath: '/tmp/lf.txt', edits: [{ oldString: 'line1\nline2', newString: 'X' }] });
    // 'line1\nline2' DOES match in an LF file, so this must succeed, not hint.
    expect(r.isError).toBeUndefined();
    expect((r.structuredContent as { results?: unknown[] }).results?.length).toBe(1);
  });

  it('discloses a line-ending change introduced by an edit', async () => {
    await seed();
    readImpl = async () => ({ buffer: Buffer.from('a\r\nb\r\n', 'utf8'), truncated: false, size: 6 });
    const r = await tools
      .get('file_patch')!
      .cb({ host: 'box', remotePath: '/tmp/mix.txt', edits: [{ oldString: 'a', newString: 'a\n' }] });
    expect(r.isError).toBeUndefined();
    const sc = r.structuredContent as { lineEndingBefore?: string; lineEndingAfter?: string };
    expect(sc.lineEndingBefore).toBe('crlf');
    // 'a\n' + '\r\nb\r\n' = LF then CRLF = mixed.
    expect(sc.lineEndingAfter).toBe('mixed');
    expect(text(r)).toMatch(/line endings changed/);
  });
});

describe('file_write: line-ending style disclosure', () => {
  it('discloses when writing LF content over a CRLF file', async () => {
    await seed();
    statImpl = async () => ({ size: 11, isDirectory: false, mtime: Date.now() });
    readImpl = async () => ({ buffer: Buffer.from('alpha\r\nbeta\r\n', 'utf8'), truncated: false, size: 11 });
    const r = await tools
      .get('file_write')!
      .cb({ host: 'box', remotePath: '/tmp/crlf.txt', content: 'x\ny\n', overwrite: true });
    expect(r.isError).toBeUndefined();
    const sc = r.structuredContent as { lineEndingPrior?: string; lineEndingWritten?: string };
    expect(sc.lineEndingPrior).toBe('crlf');
    expect(sc.lineEndingWritten).toBe('lf');
    expect(text(r)).toMatch(/crlf/);
    expect(text(r)).toMatch(/lf/);
  });

  it('says nothing about prior style for a file that does not exist yet', async () => {
    await seed();
    statImpl = async () => null;
    const r = await tools.get('file_write')!.cb({ host: 'box', remotePath: '/tmp/new.txt', content: 'x\n' });
    expect(r.isError).toBeUndefined();
    const sc = r.structuredContent as { lineEndingPrior?: string | null; lineEndingWritten?: string };
    expect(sc.lineEndingPrior).toBeNull();
    expect(sc.lineEndingWritten).toBe('lf');
    expect(text(r)).not.toMatch(/line-ending/);
  });

  it('discloses on append too (style mix at the boundary)', async () => {
    await seed();
    statImpl = async () => ({ size: 6, isDirectory: false, mtime: Date.now() });
    readImpl = async () => ({ buffer: Buffer.from('a\r\nb\r\n', 'utf8'), truncated: false, size: 6 });
    const r = await tools
      .get('file_write')!
      .cb({ host: 'box', remotePath: '/tmp/crlf.txt', content: 'c\n', append: true });
    expect(r.isError).toBeUndefined();
    const sc = r.structuredContent as { lineEndingPrior?: string; lineEndingWritten?: string };
    expect(sc.lineEndingPrior).toBe('crlf');
    expect(sc.lineEndingWritten).toBe('lf');
  });

  it('flags content that mixes endings on its own', async () => {
    await seed();
    statImpl = async () => null; // new file
    const r = await tools
      .get('file_write')!
      .cb({ host: 'box', remotePath: '/tmp/mixed.txt', content: 'a\r\nb\n' });
    expect((r.structuredContent as { lineEndingWritten?: string }).lineEndingWritten).toBe('mixed');
  });

  it('append to a non-existent file creates it (stat null means "no file", not an error)', async () => {
    await seed();
    statImpl = async () => null;
    const r = await tools
      .get('file_write')!
      .cb({ host: 'box', remotePath: '/tmp/brand-new.txt', content: 'first\n', append: true });
    expect(r.isError).toBeUndefined();
    expect(writes).toHaveLength(1);
    expect(writes[0].opts?.append).toBe(true);
    expect(writes[0].buf.toString('utf8')).toBe('first\n');
    expect((r.structuredContent as { mode?: string }).mode).toBe('appended');
  });

  it('a genuine stat failure aborts before any write and says nothing was written', async () => {
    await seed();
    statImpl = async () => {
      throw new Error('sftp stat: permission denied');
    };
    const r = await tools.get('file_write')!.cb({ host: 'box', remotePath: '/tmp/x.txt', content: 'y\n' });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/nothing was written/);
    expect(writes).toHaveLength(0);
  });
});