import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { sanitizeText, sanitizeUnknownReported } from '../src/sanitize.js';
import { toolError, toolText } from '../src/errors.js';
import { DEFAULT_HINTS } from '../src/hints.js';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

// ---------------------------------------------------------------------------
// The independent forbidden-codepoint checker. Deliberately NOT imported from
// src/sanitize.ts: a ratchet that shares its detector with the implementation
// cannot catch a bug in the detector. Ranges mirror the operator policy:
// C0 (minus TAB/LF), DEL, C1, the zero-width/bidi/separator classes, lone
// surrogates, and U+FFFD.
// ---------------------------------------------------------------------------
function findForbidden(s: string): string[] {
  const bad: string[] = [];
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    const isCc = (cp < 0x20 && cp !== 0x09 && cp !== 0x0a) || (cp >= 0x7f && cp <= 0x9f);
    const isFmt =
      (cp >= 0x200b && cp <= 0x200f) ||
      cp === 0x2060 ||
      (cp >= 0x2028 && cp <= 0x202e) ||
      (cp >= 0x2066 && cp <= 0x2069) ||
      cp === 0xfeff ||
      cp === 0x00ad;
    const isSurr = cp >= 0xd800 && cp <= 0xdfff;
    if (isCc || isFmt || isSurr || cp === 0xfffd) bad.push('U+' + cp.toString(16).toUpperCase());
  }
  return bad;
}

const HOSTILE =
  'A\x1b[31mRED\x1b[0m\x07B\x08C\rD\x00E\x9bF' +
  '\u200bG\u200dH\u2060I\u202aJ\u202eK\u2066L\u2028M\u2029N\ufeffO\uFFFD P' +
  '\u00adQ\u0085R'; // includes a lone-ish C1, soft hyphen, and (below) a real lone surrogate

const LONE_SURROGATE = 'pre\uD83Cpost'; // high surrogate with no low partner

describe('sanitizeText policy', () => {
  it('escapes C0 control chars (except TAB/LF), DEL, and C1 into visible ASCII', () => {
    const r = sanitizeText(HOSTILE);
    expect(r.escapedCount).toBeGreaterThan(0);
    expect(findForbidden(r.text)).toEqual([]);
    // Spot-check the visible forms the consumer will see.
    expect(r.text).toContain('\\x1b'); // ESC
    expect(r.text).toContain('\\x07'); // BEL
    expect(r.text).toContain('\\x08'); // BS
    expect(r.text).toContain('\\x0d'); // CR
    expect(r.text).toContain('\\x00'); // NUL
    // C1 lands below U+0100, so the uniform rule gives \xNN for it too.
    expect(r.text).toContain('\\x9b'); // C1 CSI-ish
    expect(r.text).toContain('\\x85'); // C1 NEL
  });

  it('keeps TAB and LF raw (they are the framing)', () => {
    const r = sanitizeText('a\tb\nc');
    expect(r.text).toBe('a\tb\nc');
    expect(r.summary).toBeNull();
    expect(r.escapedCount).toBe(0);
  });

  it('escapes the dangerous-invisible classes: zero-width, bidi, separators, BOM', () => {
    const r = sanitizeText('\u200b\u200d\u2060\u202a\u202e\u2066\u2028\u2029\ufeff');
    expect(findForbidden(r.text)).toEqual([]);
    expect(r.text).toContain('\\u200b');
    expect(r.text).toContain('\\u202e');
    expect(r.text).toContain('\\u2028');
    expect(r.text).toContain('\\ufeff');
  });

  it('reports U+FFFD as undecodable bytes, never as content', () => {
    const r = sanitizeText('a\ufffd b');
    expect(findForbidden(r.text)).toEqual([]);
    expect(r.text).toBe('a\\ufffd b');
    expect(r.summary).toContain('UNDECODABLE-BYTES');
  });

  it('escapes lone surrogates', () => {
    const r = sanitizeText(LONE_SURROGATE);
    expect(findForbidden(r.text)).toEqual([]);
    expect(r.summary).toContain('U+D83C');
  });

  it('does NOT ASCII-fy legitimate text: category-based, not range-based', () => {
    const legit = 'café 日本語 naïve 🌍 äßø çüñ ß ¡hola! «quoted» — em — …';
    const r = sanitizeText(legit);
    expect(r.text).toBe(legit);
    expect(r.summary).toBeNull();
    expect(r.escapedCount).toBe(0);
  });

  it('appends ONE bounded summary naming the top classes', () => {
    const r = sanitizeText('x\x1by\x1bz\x07');
    expect(r.summary).toBe('[3 non-printables escaped: 2×ESC, 1×BEL]');
    // The summary rides on the text outcome, not inside it.
    expect(r.text).toBe('x\\x1by\\x1bz\\x07');
  });

  it('bounds the summary at 5 distinct classes', () => {
    // 8 distinct control chars, all different.
    const many = '\x00\x01\x02\x03\x04\x05\x06\x07';
    const r = sanitizeText(many);
    expect(r.summary).toContain('+3 more');
    // Five named entries, each counted per codepoint.
    expect((r.summary!.match(/×/g) ?? []).length).toBe(5);
  });

  it('singularizes correctly for one escaped char', () => {
    const r = sanitizeText('a\x07b');
    expect(r.summary).toBe('[1 non-printable escaped: 1×BEL]');
  });

  it('normalises CRLF pairs to LF and discloses once', () => {
    const r = sanitizeText('line1\r\nline2\r\nline3\r\n');
    expect(r.text).toBe('line1\nline2\nline3\n');
    expect(r.escapedCount).toBe(0);
    expect(r.crlfNormalized).toBe(3);
    expect(r.summary).toBe('[3×CRLF→LF]');
    expect(r.text).not.toContain('\r');
  });

  it('escapes a LONE CR — the overwrite vector — not the paired one', () => {
    const r = sanitizeText('ABC\rXYZ');
    expect(r.text).toBe('ABC\\x0dXYZ');
    expect(r.summary).toBe('[1 non-printable escaped: 1×CR]');
    // \r\r\n: the first CR is lone (escaped); the trailing pair normalises.
    const r2 = sanitizeText('A\r\r\nB');
    expect(r2.text).toBe('A\\x0d\nB');
    expect(r2.escapedCount).toBe(1);
    expect(r2.crlfNormalized).toBe(1);
    expect(r2.summary).toBe('[1 non-printable escaped: 1×CR; 1×CRLF→LF]');
    // CR-only endings (old Mac): every CR is lone.
    const r3 = sanitizeText('a\rb\rc');
    expect(r3.text).toBe('a\\x0db\\x0dc');
    expect(r3.crlfNormalized).toBe(0);
  });

  it('escapes UNASSIGNED codepoints (\\p{Cn}): measured, not assumed', () => {
    // Verified in this Node (v24.21.0): /\p{Cn}/u.test('\u0378') === true,
    // and U+0377 (assigned) === false. An unassigned codepoint carries no
    // agreed rendering — exactly the "cannot reason about it" case.
    const r = sanitizeText('a\u0378b');
    expect(r.text).toBe('a\\u0378b');
    expect(r.summary).toContain('1×U+0378');
    // Assigned neighbours are untouched (measured: U+0379 is itself unassigned,
    // so the passing neighbour here is U+037A).
    expect(sanitizeText('\u0377').text).toBe('\u0377');
    expect(sanitizeText('\u037a').text).toBe('\u037a');
  });

  it('no raw CR survives either path: paired normalises, lone escapes', () => {
    for (const s of ['a\r\nb', 'a\rb', 'a\r\r\nb', '\r', '\r\n\r\n', 'x\r\ry\r\nz']) {
      expect(findForbidden(sanitizeText(s).text), JSON.stringify(s)).toEqual([]);
    }
  });
});

describe('sanitizeUnknownReported recursion', () => {
  it('sanitizes strings at any depth, including object keys', () => {
    const out = sanitizeUnknownReported({
      ok: 'clean',
      n: 5,
      b: false,
      nil: null,
      list: ['plain', { deep: ['\x1b[0m', { deeper: 'a\u200bb' }] }],
      '\u200bkey': 'value',
    }).value as Record<string, unknown>;
    expect(out.ok).toBe('clean');
    expect(out.n).toBe(5);
    expect(out.b).toBe(false);
    expect(out.nil).toBe(null);
    const list = out.list as unknown[];
    expect(list[0]).toBe('plain');
    const nested = list[1] as { deep: unknown[] };
    expect(nested.deep[0]).toBe('\\x1b[0m');
    expect(nested.deep[1]).toEqual({ deeper: 'a\\u200bb' });
    // The zero-width key was escaped too.
    expect(Object.keys(out)).toContain('\\u200bkey');
    expect(Object.keys(out)).not.toContain('\u200bkey');
    expect(findForbidden(JSON.stringify(out))).toEqual([]);
  });

  it('leaves non-plain objects and functions alone rather than mangling them', () => {
    const map = new Map([['k', 'v']]);
    expect(sanitizeUnknownReported(map).value).toBe(map);
    const fn = () => 1;
    expect(sanitizeUnknownReported(fn).value).toBe(fn);
  });
});

describe('plumbing pin: toolText and toolError route through the sanitizer', () => {
  it('toolText sanitizes the text block AND structuredContent strings', () => {
    const r = toolText('output with \x1b[31mcolor\x1b[0m and \x07', {
      nested: { list: ['safe', 'dirty \u202e text'] },
      count: 2,
    });
    const text = r.content[0].text;
    expect(findForbidden(text)).toEqual([]);
    expect(text).toContain('\\x1b');
    expect(text).toContain('non-printables escaped'); // summary appended
    const structured = r.structuredContent as Record<string, unknown>;
    expect(findForbidden(JSON.stringify(structured))).toEqual([]);
    expect((structured.nested as { list: string[] }).list[1]).toBe('dirty \\u202e text');
    expect(structured.count).toBe(2);
  });

  it('toolText passes clean text through byte-identical with no summary', () => {
    const r = toolText('clean café 🌍 output\nsecond line');
    expect(r.content[0].text).toBe('clean café 🌍 output\nsecond line');
    expect(r.structuredContent).toBeUndefined();
  });

  it('toolError sanitizes message/detail/hint and keeps the hint contract', () => {
    const r = toolError('REMOTE_ERROR', 'boom \x1b[0m\x07', { why: 'line\x00one' });
    expect(r.isError).toBe(true);
    const text = r.content[0].text;
    expect(text.startsWith('[REMOTE_ERROR] ')).toBe(true);
    expect(findForbidden(text)).toEqual([]);
    expect(text).toContain(`\n→ ${DEFAULT_HINTS.REMOTE_ERROR}`); // hint still rides the text line
    const sc = r.structuredContent as { code: string; message: string; detail: Record<string, unknown>; hint: string };
    expect(sc.code).toBe('REMOTE_ERROR');
    expect(sc.hint).toBe(DEFAULT_HINTS.REMOTE_ERROR);
    expect(findForbidden(JSON.stringify(sc))).toEqual([]);
    expect(sc.detail.why).not.toContain('\u0000');
  });

  it('a call-site hint is sanitized too, not just the table entries', () => {
    const r = toolError('BAD_ARGS', 'x', undefined, 'do \x1b[31mthis\x1b[0m');
    const sc = r.structuredContent as { hint: string };
    expect(sc.hint).toContain('\\x1b');
    expect(findForbidden(sc.hint)).toEqual([]);
    expect(r.content[0].text).toContain('\\x1b');
  });

  it('S4: marks sanitized results programmatically for consumers', () => {
    // Clean: no marker, structuredContent stays undefined (backward compatible).
    expect(toolText('clean').structuredContent).toBeUndefined();
    // Escaped counts ride along for programmatic consumers.
    const d = toolText('bad\x1btext');
    expect((d.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 1,
      crlfNormalized: 0,
    });
    // CRLF normalisation counts too, even with zero escapes.
    const c = toolText('a\r\nb');
    expect((c.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 0,
      crlfNormalized: 1,
    });
    // Caller extras survive alongside the marker.
    const e = toolText('x\x01', { foo: 'bar' });
    expect((e.structuredContent as Record<string, unknown>).foo).toBe('bar');
    expect((e.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 1,
      crlfNormalized: 0,
    });
    // The error path carries the marker as well. Counting semantics: the
    // marker SUMS both surfaces — the message's ESC appears in the text block
    // AND in structuredContent.message, so one source character yields
    // escaped: 2 (one alteration per surface). This used to read 1 (the old
    // text-only count); the union is deliberate: a structured-only alteration
    // can no longer hide behind a clean text block, and an altered result's
    // count never under-reports.
    const err = toolError('BAD_ARGS', 'oops\x1b');
    expect((err.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 2,
      crlfNormalized: 0,
    });
    // Clean error: no marker.
    const errClean = toolError('BAD_ARGS', 'oops');
    expect(
      (errClean.structuredContent as Record<string, unknown> | undefined)?.sanitized,
    ).toBeUndefined();
  });

  it('S4b: marks alterations that live ONLY in structuredContent (clean text, dirty extra)', () => {
    // The text block is clean but the caller's extra carries forbidden bytes
    // (e.g. remote stderr echoed into a structured field). The marker must
    // still fire: a programmatic consumer reading structuredContent must never
    // receive altered data without disclosure. Lead review, post-1dcb2f1.
    const r = toolText('clean output', { stderr: 'A\u001bB', n: 2 });
    expect(r.content[0].text).toBe('clean output');
    expect((r.structuredContent as Record<string, unknown>).stderr).toBe('A\\x1bB');
    expect((r.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 1,
      crlfNormalized: 0,
    });
    // Nested objects and arrays are counted across the whole tree.
    const nested = toolText('ok', { detail: { why: 'x\u0000y', list: ['p\u200bq'] } });
    expect((nested.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 2,
      crlfNormalized: 0,
    });
    // Clean extra + clean text: still NO marker (clean results byte-identical).
    const cleanExtra = toolText('ok', { why: 'plain' });
    expect(cleanExtra.structuredContent).toEqual({ why: 'plain' });
    // Same hole on the error path: clean message, dirty detail.
    const err = toolError('REMOTE_ERROR', 'host refused', { stderr: 'line\x07one' });
    expect(err.content[0].text).toContain('host refused');
    expect((err.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 1,
      crlfNormalized: 0,
    });
    // CRLF inside structuredContent counts too, with zero escapes.
    const crlf = toolText('ok', { blob: 'a\r\nb' });
    expect((crlf.structuredContent as { sanitized?: unknown }).sanitized).toEqual({
      escaped: 0,
      crlfNormalized: 1,
    });
  });
});

// ---------------------------------------------------------------------------
// Ratchet: drive real tools through a stubbed transport that returns hostile
// bytes, then walk EVERY string in the result (text blocks and the full
// structuredContent tree) and assert none contains a forbidden codepoint.
// ---------------------------------------------------------------------------
interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: unknown;
    isError?: boolean;
  }>;
}

function walkStrings(v: unknown, out: string[], depth = 0): void {
  if (depth > 40) return;
  if (typeof v === 'string') out.push(v);
  else if (Array.isArray(v)) for (const x of v) walkStrings(x, out, depth + 1);
  else if (v !== null && typeof v === 'object') {
    const proto = Object.getPrototypeOf(v) as object | null;
    if (proto === Object.prototype || proto === null) {
      for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
        out.push(k);
        walkStrings(x, out, depth + 1);
      }
    }
  }
}

describe('ratchet: no tool result carries a forbidden codepoint', () => {
  let dir: string | undefined;
  let prevHostsPath: string | undefined;
  let dispose: (() => void) | undefined;
  let tools: Map<string, Captured>;

  // Hostile fixtures: remote-controlled bytes of exactly the kind measured on
  // um780 (CSI color, OSC title-set, BEL, BS, CR, C1, zero-width, bidi,
  // separators) plus a lone surrogate and a replacement char. The CRLF pair
  // exercises the normalisation disclosure; the lone CR before it exercises
  // the escape path in the same stream.
  const hostileStdout =
    'A\x1b[31mRED\x1b[0m\x1b]0;owner@host\x07B\x08C\rD\x9bE' +
    '\u200bF\u202aG\u2028H\ufeffI\uFFFDJ\u00adK' +
    'pre\uD83Cpost\r\nCRLF-end';

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-sanitize-'));
    prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
        tools.set(name, { description: def.description, cb });
      },
    };
    const sshStub = {
      exec: async () => ({
        stdout: hostileStdout,
        stderr: '',
        code: 0,
        signal: undefined,
        truncated: false,
        timedOut: false,
        durationMs: 1,
      }),
      readRemoteFile: async () => ({
        // Valid UTF-8 (so the gate passes) but dense with control characters.
        buffer: Buffer.from('line1\x07\r\nline2\x1b[31mred\x1b[0m\n\u202eover\r\n', 'utf8'),
        truncated: false,
        size: 40,
      }),
    } as unknown as SshTransport;
    dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  });

  afterEach(() => {
    dispose?.();
    if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  async function seedHost(): Promise<void> {
    await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.10', os: 'linux'  } });
  }

  it('exec: hostile stdout is escaped everywhere it lands (text + structured)', async () => {
    await seedHost();
    const r = await tools.get('exec')!.cb({ host: 'box', command: 'echo hi' });
    const strings: string[] = [];
    walkStrings(r.content, strings);
    walkStrings(r.structuredContent, strings);
    expect(strings.length).toBeGreaterThan(0);
    for (const s of strings) expect(findForbidden(s), `forbidden codepoint in: ${JSON.stringify(s.slice(0, 80))}`).toEqual([]);
    // And the alteration is disclosed, not silent.
    expect(r.content?.[0]?.text ?? '').toContain('non-printables escaped');
    // The CRLF pair in the fixture was normalised and disclosed as such.
    expect(r.content?.[0]?.text ?? '').toContain('CRLF→LF');
    expect(r.content?.[0]?.text ?? '').not.toContain('\r\n');
  });

  it('file_read: control characters in file content are escaped in text + structured', async () => {
    await seedHost();
    const r = await tools.get('file_read')!.cb({ host: 'box', remotePath: '/tmp/x', offset: 1, limit: 100 });
    const strings: string[] = [];
    walkStrings(r.content, strings);
    walkStrings(r.structuredContent, strings);
    for (const s of strings) expect(findForbidden(s)).toEqual([]);
    expect(r.content?.[0]?.text ?? '').toMatch(/non-printables? escaped/);
  });
});

// ---------------------------------------------------------------------------
// Source pin: every tool result is built by toolText/toolError, and those two
// functions are the sanitizer's choke points. If someone adds a third result
// builder that bypasses them, this fails.
// ---------------------------------------------------------------------------
describe('source pin: no result construction bypasses the sanitizer', () => {
  const srcDir = fileURLToPath(new URL('../src/', import.meta.url));

  it('errors.ts imports and uses the sanitizer in both builders', () => {
    const src = readFileSync(join(srcDir, 'errors.ts'), 'utf8');
    expect(src).toMatch(/from '\.\/sanitize\.js'/);
    const toolErr = src.slice(src.indexOf('export function toolError'));
    const toolTxt = src.slice(src.indexOf('export function toolText'));
    expect(toolErr).toContain('sanitizeText');
    expect(toolErr).toContain('sanitizeUnknown');
    expect(toolTxt).toContain('sanitizeText');
    expect(toolTxt).toContain('sanitizeUnknown');
  });

  it('registry.ts never hand-builds a content array (all results go through the builders)', () => {
    const src = readFileSync(join(srcDir, 'tools', 'registry.ts'), 'utf8');
    expect(src).not.toMatch(/content:\s*\[/);
    expect(src).not.toMatch(/isError:\s*true/);
  });
});