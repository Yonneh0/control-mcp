// file-encoding.test.ts — UTF-8/newline/byte-exactness at the file boundaries:
// the tool-side encoding gates (file_read validity, line-ending disclosure,
// patch write-back accounting), the transfer byte-exactness pins (adb pull/push
// argv + payload, SFTP fastPut/fastGet hand-off), and the truncation/validity
// primitive math. Merged from file-encoding / file-bytes-exact / utf8-boundary;
// every case title preserved verbatim. file-encoding's file-scope beforeEach/
// afterEach (env + registerTools) now also wrap the other two files' tests —
// they are inert there (neither reads the hosts env var nor the tool registry);
// the child_process mock from file-bytes-exact is the file's only mocker and
// neither other file spawns processes.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, type SFTPWrapper } from 'ssh2';
import type { ClientSFTPCallback } from 'ssh2';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { SshTransport } from '../src/transports/ssh.js';
import { pullFile, pushFile } from '../src/transports/adb.js';
import { expandPath } from '../src/config/secrets.js';
import type { ResolvedHost } from '../src/hosts/store.js';
import {
  cutAtCodepointBoundary,
  decodeUtf8Strict,
  detectLineEnding,
  detectLineEndingBytes,
  hasUtf8Bom,
  isValidUtf8,
} from '../src/transports/utf8.js';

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
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.10', os: 'linux'  } });
}

describe('file_read: UTF-8 validity gate', () => {
  it('refuses invalid UTF-8 instead of showing U+FFFD as content', async () => {
    await seed();
    readImpl = async () => ({ buffer: CP1252_FIXTURE, truncated: false, size: 6 });
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/cp1252.txt' });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/not valid UTF-8/i);
    // The hint must point at the byte-exact path.
    expect(text(r)).toContain('file_transfer');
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
    expect(text(r)).toContain('file_transfer');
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

// Byte-exactness pins for the transfer paths. The operator's requirement:
// file_transfer upload/download and the adb_files pull/push actions must stay byte-exact for
// content containing NUL, ESC, and CRLF — pinned, not assumed.
//
// What CAN be pinned here:
//   - our code never decodes, re-encodes, or transforms the payload (the
//     hostile fixture contains NUL and a lone 0x85 byte: any toString/re-from
//     round trip would corrupt them into U+FFFD sequences, failing equality);
//   - the exact argv/paths handed to the transfer mechanism;
//   - the reported byte counts are the measured sizes, not estimates.
//
// What CANNOT be pinned here (admitted gap): the byte fidelity of ssh2's
// fastPut/fastGet and of the adb binary itself — those run outside this
// process. What we control is everything before and after the hand-off.

// Hostile payload: NUL, an ESC-started CSI, CRLF, a lone 0x85 (invalid UTF-8
// alone), a valid 2-byte UTF-8 char, LF. Any text decode/re-encode corrupts it.
const HOSTILE = Buffer.from([0x41, 0x00, 0x1b, 0x5b, 0x33, 0x31, 0x6d, 0x0d, 0x0a, 0x85, 0xc3, 0xa9, 0x0a]);

// --- stubbed child_process for the adb paths (same pattern as
// test/adb-hardening.test.ts: capture argv, script the outcome) --------------
const h = vi.hoisted(() => ({
  calls: [] as { cmd: string; args: string[] }[],
  script: {} as { code?: number; onCall?: (args: string[]) => void },
}));

vi.mock('node:child_process', async (importOriginal) => {
  const orig = await importOriginal<typeof import('node:child_process')>();
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const make = (): any => {
    const map = new Map<string, ((...a: unknown[]) => void)[]>();
    return {
      on(name: string, fn: (...a: unknown[]) => void) {
        map.set(name, [...(map.get(name) ?? []), fn]);
      },
      once(name: string, fn: (...a: unknown[]) => void) {
        const wrapped = (...a: unknown[]) => {
          map.set(name, (map.get(name) ?? []).filter((x) => x !== wrapped));
          fn(...a);
        };
        map.set(name, [...(map.get(name) ?? []), wrapped]);
      },
      emit(name: string, ...args: unknown[]) {
        for (const fn of [...(map.get(name) ?? [])]) fn(...args);
      },
    };
  };
  const spawn = (cmd: string, args: string[] = [], _opts: unknown = {}): any => {
    const child: any = make();
    child.stdout = make();
    child.stderr = make();
    child.exitCode = null;
    child.signalCode = null;
    child.kill = () => true;
    h.calls.push({ cmd, args });
    setImmediate(() => {
      const script = h.script ?? {};
      try {
        script.onCall?.(args);
      } catch {
        /* a throwing side effect must not wedge the child */
      }
      child.exitCode = script.code ?? 0;
      child.emit('close', child.exitCode, null);
    });
    return child;
  };
  return {
    ...orig,
    spawn,
    default: { ...((orig as unknown as { default?: Record<string, unknown> }).default ?? {}), spawn },
  };
});

describe('adb pull/push stay byte-exact (pinned, not assumed)', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-bytes-'));
    h.calls = [];
    h.script = {};
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('adb pull: the file adb lands is returned with its measured size, untransformed', async () => {
    const local = join(dir, 'pulled.bin');
    h.script = {
      code: 0,
      onCall: (args) => {
        // Stand in for the adb child writing the remote bytes locally.
        writeFileSync(args[4], HOSTILE);
      },
    };
    const res = await pullFile('TESTSERIAL', '/sdcard/hostile.bin', local);
    expect(res.bytes).toBe(HOSTILE.length);
    expect(readFileSync(local)).toEqual(HOSTILE);
    // argv passthrough: serial, remote, and local arrive exactly as given.
    expect(h.calls[0].args).toEqual(['-s', 'TESTSERIAL', 'pull', '/sdcard/hostile.bin', local]);
  });

  it('adb push: the local file is handed to adb untouched and the size is measured', async () => {
    const local = join(dir, 'pushed.bin');
    writeFileSync(local, HOSTILE);
    h.script = { code: 0 };
    const res = await pushFile('TESTSERIAL', local, '/sdcard/hostile.bin');
    expect(res.bytes).toBe(HOSTILE.length);
    expect(h.calls[0].args).toEqual(['-s', 'TESTSERIAL', 'push', local, '/sdcard/hostile.bin']);
    // Our code never reads the payload: it is still exactly what we wrote.
    expect(readFileSync(local)).toEqual(HOSTILE);
  });
});

// --- SFTP seam: drive uploadFile/downloadFile through a fake sftp channel ----
describe('SFTP upload/download hand the bytes over untouched', () => {
  let dir: string;
  let keyPath: string;
  let fastPutCalls: Array<[string, string]>;
  let fastGetCalls: Array<[string, string]>;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-sftp-'));
    keyPath = join(dir, 'k.ed25519');
    writeFileSync(keyPath, 'not-a-real-key\n', 'utf8');
    fastPutCalls = [];
    fastGetCalls = [];
    vi.spyOn(Client.prototype, 'connect').mockImplementation(function (this: Client) {
      this.emit('ready');
      return this;
    });
    const fakeSftp = {
      fastPut: (local: string, remote: string, cb: (err?: Error | null) => void) => {
        fastPutCalls.push([local, remote]);
        cb(null);
      },
      fastGet: (remote: string, local: string, cb: (err?: Error | null) => void) => {
        fastGetCalls.push([remote, local]);
        // Stand in for the server pushing bytes: write the hostile payload.
        writeFileSync(local, HOSTILE);
        cb(null);
      },
      stat: (_remote: string, cb: (err: Error | null, st: { size: number }) => void) => {
        cb(null, { size: HOSTILE.length });
      },
      end: () => {},
    };
    vi.spyOn(Client.prototype, 'sftp').mockImplementation(function (
      this: Client,
      cb: ClientSFTPCallback,
    ) {
      setImmediate(() => cb(undefined, fakeSftp as unknown as SFTPWrapper));
      return this;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  function host(): ResolvedHost {
    return {
      name: 'sftp-host',
      address: '192.0.2.79',
      alternateAddresses: [],
      os: 'linux',
      ssh: { port: 22, user: 'u', privateKeyPath: keyPath },
    } as unknown as ResolvedHost;
  }

  it('uploadFile passes the local path over untouched and reports measured sizes', async () => {
    const local = join(dir, 'up.bin');
    writeFileSync(local, HOSTILE);
    const t = new SshTransport();
    const res = await t.uploadFile(host(), '192.0.2.79', local, '/remote/up.bin');
    expect(fastPutCalls).toHaveLength(1);
    expect(fastPutCalls[0][0]).toBe(expandPath(local));
    expect(fastPutCalls[0][1]).toBe('/remote/up.bin');
    expect(res.bytes).toBe(HOSTILE.length);
    expect(res.remoteBytes).toBe(HOSTILE.length);
    expect(res.verified).toBe(true);
  });

  it('downloadFile writes what the server sent, byte for byte, and verifies the size', async () => {
    const local = join(dir, 'down.bin');
    const t = new SshTransport();
    const res = await t.downloadFile(host(), '192.0.2.79', '/remote/down.bin', local);
    expect(fastGetCalls).toHaveLength(1);
    expect(fastGetCalls[0]).toEqual(['/remote/down.bin', expandPath(local)]);
    // The decisive assertion: NUL and lone 0x85 survive — a decode/re-encode
    // anywhere in our path would have turned them into U+FFFD bytes.
    expect(readFileSync(local)).toEqual(HOSTILE);
    expect(res.bytes).toBe(HOSTILE.length);
    expect(res.verified).toBe(true);
  });
});


// Unit pins for the truncation/validity primitives. The end-to-end behaviour
// (file_read refusing invalid UTF-8, cutting maxBytes on a codepoint boundary)
// is pinned in test/file-encoding.test.ts; this file pins the math.

const euro = Buffer.from('€', 'utf8'); // E2 82 AC — 3 bytes
const ab = Buffer.from('ab', 'utf8');

describe('cutAtCodepointBoundary', () => {
  it('returns the buffer untouched when it already fits', () => {
    const buf = Buffer.concat([ab, euro]);
    expect(cutAtCodepointBoundary(buf, 100)).toBe(buf); // same reference: no copy
    expect(cutAtCodepointBoundary(buf, buf.length)).toBe(buf);
  });

  it('never leaves a partial multibyte sequence at the end', () => {
    // 59 euros = 177 bytes; cut at 179 lands inside the 60th euro.
    const buf = Buffer.concat(Array(62).fill(euro));
    const cut = cutAtCodepointBoundary(buf, 179);
    expect(cut.length).toBe(177);
    expect(cut.toString('utf8')).not.toContain('\uFFFD');
    expect(() => new TextDecoder('utf-8', { fatal: true }).decode(cut)).not.toThrow();
  });

  it('drops the whole character when a 2/3/4-byte sequence straddles the cut', () => {
    const two = Buffer.from('é', 'utf8'); // C3 A9
    const three = euro;
    const four = Buffer.from('𞤀', 'utf8'); // F0 9E A4 80 (Adlam)
    for (const seq of [two, three, four]) {
      const buf = Buffer.concat([Buffer.from('x'), seq]);
      for (let cut = 1; cut < buf.length; cut++) {
        const out = cutAtCodepointBoundary(buf, cut);
        expect(out.length).toBeLessThanOrEqual(cut);
        expect(() => new TextDecoder('utf-8', { fatal: true }).decode(out)).not.toThrow();
      }
    }
  });

  it('keeps everything when the cut lands exactly on a boundary', () => {
    const buf = Buffer.concat([Buffer.from('x'), euro, Buffer.from('y')]);
    const out = cutAtCodepointBoundary(buf, 4); // 'x' + full euro
    expect(out.toString('utf8')).toBe('x€');
    const out2 = cutAtCodepointBoundary(buf, 7); // everything
    expect(out2.toString('utf8')).toBe('x€y');
  });

  it('handles the degenerate cuts', () => {
    expect(cutAtCodepointBoundary(euro, 0).length).toBe(0);
    expect(cutAtCodepointBoundary(Buffer.alloc(0), 5).length).toBe(0);
    // A buffer that is nothing but continuation bytes (corrupt input) must not
    // loop forever or throw: cutting anywhere inside it drains to empty.
    expect(cutAtCodepointBoundary(Buffer.from([0x80, 0x80, 0x80]), 2).length).toBe(0);
    // When the whole (invalid) buffer fits, it is returned as-is — the cut
    // guarantee is about not SPLITTING a sequence, not about validating input;
    // validity is the caller's gate (decodeUtf8Strict / isValidUtf8).
    const corrupt = Buffer.from([0x80, 0x80, 0x80]);
    expect(cutAtCodepointBoundary(corrupt, 3)).toBe(corrupt);
  });
});

describe('strict decode + validity', () => {
  it('isValidUtf8 accepts valid and rejects cp1252-style bytes', () => {
    expect(isValidUtf8(Buffer.from('café €', 'utf8'))).toBe(true);
    // 'caf\xe9?' — the exact shape of the measured data-loss fixture.
    expect(isValidUtf8(Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x3f, 0x0a]))).toBe(false);
    expect(isValidUtf8(Buffer.from([0xe2, 0x82]))).toBe(false); // truncated euro
  });

  it('decodeUtf8Strict throws instead of substituting U+FFFD', () => {
    expect(() => decodeUtf8Strict(Buffer.from([0x63, 0x61, 0x66, 0xe9]))).toThrow(TypeError);
    expect(decodeUtf8Strict(Buffer.from('ok', 'utf8'))).toBe('ok');
  });

  it('decodeUtf8Strict strips a leading BOM (callers must re-add it on write-back)', () => {
    const buf = Buffer.from([0xef, 0xbb, 0xbf, 0x68, 0x69]);
    expect(decodeUtf8Strict(buf)).toBe('hi');
    expect(hasUtf8Bom(buf)).toBe(true);
    expect(hasUtf8Bom(Buffer.from('hi'))).toBe(false);
  });
});

describe('line-ending detection', () => {
  it('classifies lf / crlf / mixed / none', () => {
    expect(detectLineEnding('a\nb\n')).toBe('lf');
    expect(detectLineEnding('a\r\nb\r\n')).toBe('crlf');
    expect(detectLineEnding('a\r\nb\n')).toBe('mixed');
    expect(detectLineEnding('no newlines')).toBe('none');
    expect(detectLineEnding('')).toBe('none');
    // A leading \n is a lone LF even at index 0.
    expect(detectLineEnding('\nx')).toBe('lf');
  });

  it('byte-level sibling agrees and works on non-UTF8 input', () => {
    expect(detectLineEndingBytes(Buffer.from('a\r\nb\r\n'))).toBe('crlf');
    // Invalid UTF-8 elsewhere must not derail the ASCII scan.
    expect(detectLineEndingBytes(Buffer.from([0xe9, 0x0d, 0x0a, 0x61, 0x0a]))).toBe('mixed');
  });
});
