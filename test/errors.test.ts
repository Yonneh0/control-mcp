// errors.test.ts — the error/hint contract: every ErrCode's toolError shape
// and the DEFAULT_HINTS table it falls back to. Merged from errors / hints;
// every case title preserved verbatim (the hints file's local CODES constant
// is renamed HINT_CODES to avoid colliding with the errors file's CODES;
// titles interpolate row.code and are unaffected).
import { describe, it, expect } from 'vitest';
import { ERR_CODES, toolError } from '../src/errors.js';
import { DEFAULT_HINTS, execOutcomeHint } from '../src/hints.js';
import type { ErrCode } from '../src/errors.js';

// Derived from the runtime code list, not hand-written: every code that exists
// is pinned by the plumbing tests below, and a new code cannot slip in unpinned.
const CODES: Array<{ code: ErrCode; message: string }> = ERR_CODES.map((code) => ({
  code,
  message: `synthetic failure for ${code}`,
}));

describe('toolError', () => {
  it.each(CODES)('refuses $code with one text block and matching structuredContent', (row) => {
    const result = toolError(row.code, row.message);
    expect(result.isError).toBe(true);
    expect(result.content.length).toBe(1);
    expect(result.content[0].type).toBe('text');
    expect(result.content[0].text.startsWith(`[${row.code}] ${row.message}`)).toBe(true);
    expect(result.structuredContent.code).toBe(row.code);
    expect(result.structuredContent.message).toBe(row.message);
    // No detail argument means no detail key: a client rendering structuredContent
    // must not have to filter an empty object out of every refusal.
    expect(result.structuredContent.detail).toBeUndefined();
  });

  // Self-learning contract: EVERY error carries an actionable next step, both in
  // the visible text line (so single-block clients recover) and structuredContent.
  it.each(CODES)('every $code error carries a non-empty hint in text and structuredContent', (row) => {
    const result = toolError(row.code, row.message);
    expect(typeof result.structuredContent.hint).toBe('string');
    expect((result.structuredContent.hint as string).length).toBeGreaterThan(20);
    expect(result.content[0].text.includes(result.structuredContent.hint as string)).toBe(true);
    expect(result.content[0].text.includes('\n→ ')).toBe(true);
  });

  // Ratchet: the hint plumbing (hint ?? DEFAULT_HINTS[code], riding on both the
  // text line and structuredContent) is pinned for EVERY code WITH an explicit
  // override too. Boundary: this pins the in-process contract; SDK-level zod
  // refusals sit inside it only once the registry pre-parses before the SDK's
  // own validation (registry.ts define()).
  it.each(CODES)('$code override replaces the default hint in both surfaces', (row) => {
    const custom = `site-specific recovery for ${row.code}`;
    const result = toolError(row.code, row.message, { probe: 'synthetic' }, custom);
    expect(result.structuredContent.hint).toBe(custom);
    expect(result.content[0].text.endsWith(`\n→ ${custom}`)).toBe(true);
    expect(result.content[0].text).not.toContain(DEFAULT_HINTS[row.code]);
  });

  it('lets a call site override the default hint', () => {
    const custom = 'retry with host=n100; that is the only Windows host configured';
    const result = toolError('BAD_ARGS', 'unknown host "n10"', { host: 'n10' }, custom);
    expect(result.structuredContent.hint).toBe(custom);
    expect(result.content[0].text.endsWith(`\n→ ${custom}`)).toBe(true);
  });

  // A message that carries bracketed context must not confuse the code prefix,
  // which is the whole point of the text line and structuredContent pairing.
  it('keeps the code prefix distinguishable when the message itself is bracketed', () => {
    const message = '[press-room] TCP/3389 closed';
    const result = toolError('CAPABILITY_UNAVAILABLE', message);
    expect(result.content[0].text.startsWith(`[CAPABILITY_UNAVAILABLE] ${message}\n→ `)).toBe(true);
    expect(result.structuredContent.message).toBe(message);
  });

  it('passes a detail object through to structuredContent unchanged', () => {
    const detail = { command: 'Stop-Service sshd', transport: 'ssh', pid: 4123, selfSevering: true };
    const result = toolError('TRANSPORT_SEVERED_RISK', 'stopping sshd would end our own transport', detail);
    expect(result.isError).toBe(true);
    expect(result.content[0].text.startsWith('[TRANSPORT_SEVERED_RISK] stopping sshd would end our own transport')).toBe(true);
    expect(result.structuredContent.code).toBe('TRANSPORT_SEVERED_RISK');
    expect(result.structuredContent.detail).toEqual(detail);
    // structuredContent has to survive a JSON round-trip on the wire.
    expect(JSON.parse(JSON.stringify(result.structuredContent.detail))).toEqual(detail);
  });

  it('keeps a detail that only carries nested values', () => {
    const detail = { probe: { tcp: false, ssh: true }, attempts: [1, 2, 3] };
    const result = toolError('HOST_UNREACHABLE', 'neither interface answered', detail);
    expect(result.structuredContent.detail).toEqual(detail);
    expect(result.content[0].text.startsWith('[HOST_UNREACHABLE] ')).toBe(true);
  });
});


// The runtime half of the self-learning contract: the codes come from the
// registry's ERR_CODES tuple, not a hand-listed mirror of it, so adding a code
// to errors.ts automatically demands a hint here and removing one catches a
// stale hint. The compile-time half still holds: DEFAULT_HINTS is a
// Record<ErrCode, string>, so a missing entry fails typecheck.
const CODE_NAMES: ErrCode[] = [...ERR_CODES];
const HINT_CODES: Array<{ code: ErrCode }> = CODE_NAMES.map((code) => ({ code }));

// A hint is only worth sending if it names something the caller can act on: a
// tool to re-probe with, a knob to turn, or the narrower next step for the codes
// where no single tool fits (read stdout/stderr after a remote failure, retry
// once on an internal one). Deliberately not exact wording — the table may be
// reworded, the anchor must stay.
const RECOVERY_CONCEPTS = [
  'host_probe',
  'host_registry',
  'shell',
  'tools/list',
  'power (action "wake")',
  'net (action "arp")',
  'config',
  'timeoutMs',
  'override',
  'overwrite',
  'stdout',
  'stderr',
  'retry',
  'exit',
];

// Boilerplate we would rather have no hint than receive: filler that sounds
// helpful and tells a model nothing it can do.
const PLACEHOLDERS = ['todo', 'tbd', 'coming soon', 'not implemented', 'see docs', 'unknown error'];

describe('DEFAULT_HINTS', () => {
  // Runtime mirror of the type-level check: the table has exactly the codes the
  // union has, so a hint added for a code that no longer exists is caught too.
  it('covers every ErrCode and nothing else', () => {
    // Non-empty guard (tool-name-integrity precedent): a silently-emptied list
    // must fail loudly instead of passing vacuously against another empty list.
    expect(CODE_NAMES.length).toBeGreaterThan(0);
    expect(Object.keys(DEFAULT_HINTS).length).toBeGreaterThan(0);
    expect(Object.keys(DEFAULT_HINTS).sort()).toEqual([...CODE_NAMES].sort());
  });

  it.each(HINT_CODES)('$code has a hint long enough to be a sentence, not a label', (row) => {
    const hint = DEFAULT_HINTS[row.code];
    expect(typeof hint).toBe('string');
    expect(hint.trim().length).toBeGreaterThan(20);
  });

  // Restating the code is the most convincing form of boilerplate: it parses as
  // guidance and carries no information the [CODE] prefix did not already carry.
  it.each(HINT_CODES)('$code is not answered with its own name', (row) => {
    const hint = DEFAULT_HINTS[row.code];
    expect(hint).not.toBe(row.code);
    expect(hint.toLowerCase()).not.toBe(row.code.toLowerCase());
    expect(hint.toLowerCase()).not.toBe(row.code.toLowerCase().replace(/_/g, ' '));
  });

  it.each(HINT_CODES)('$code points at something the caller can act on', (row) => {
    const hint = DEFAULT_HINTS[row.code];
    expect(RECOVERY_CONCEPTS.some((concept) => hint.includes(concept))).toBe(true);
    expect(PLACEHOLDERS.some((filler) => hint.toLowerCase().includes(filler))).toBe(false);
  });

  // Nine identical sentences would satisfy every length check above while
  // proving nothing was learned about the individual failure.
  it('gives each code its own guidance rather than one shared fallback', () => {
    const values = Object.values(DEFAULT_HINTS);
    expect(new Set(values).size).toBe(values.length);
  });
});

describe('execOutcomeHint', () => {
  // A bare "killed by SIGTERM" teaches a model nothing about which knob to turn;
  // the signal and timeoutMs have to arrive together.
  it('names the signal and timeoutMs when a command was killed on its budget', () => {
    const hint = execOutcomeHint('SIGTERM', null) as string;
    expect(typeof hint).toBe('string');
    expect(hint.includes('SIGTERM')).toBe(true);
    expect(hint.includes('timeoutMs')).toBe(true);
  });

  // Some platforms report both; the signal is the part that explains the kill.
  it('still names the signal when an exit code comes back with it', () => {
    const hint = execOutcomeHint('SIGKILL', 137) as string;
    expect(hint.includes('SIGKILL')).toBe(true);
    expect(hint.includes('timeoutMs')).toBe(true);
  });

  // A non-zero code is the target program talking, not the transport failing;
  // conflating the two sends a caller to re-probe the network.
  it('marks a non-zero code as the target program exit and quotes the number', () => {
    const hint = execOutcomeHint(null, 5) as string;
    expect(typeof hint).toBe('string');
    expect(hint.includes('exit')).toBe(true);
    expect(hint.includes('5')).toBe(true);
  });

  // Success must stay silent: guidance on a clean exit trains the caller to
  // distrust the channel, and a half-known outcome is not a failure to explain.
  it('returns null for a clean exit and for an outcome with neither signal nor code', () => {
    expect(execOutcomeHint(null, 0)).toBeNull();
    expect(execOutcomeHint(null, null)).toBeNull();
  });
});

describe('toolError falls back to DEFAULT_HINTS', () => {
  it.each(HINT_CODES)('$code carries its table entry when the call site passes no hint', (row) => {
    const result = toolError(row.code, 'the call failed');
    expect(result.structuredContent.hint).toBe(DEFAULT_HINTS[row.code]);
    // The text line is the copy single-block clients actually see, and the
    // newline marker is what separates the diagnosis from the recovery step.
    expect(result.content[0].text.includes(`\n→ ${DEFAULT_HINTS[row.code]}`)).toBe(true);
    expect(result.content[0].text.startsWith(`[${row.code}] `)).toBe(true);
  });

  it('lets the call site replace the table entry with a more specific hint', () => {
    const code: ErrCode = 'HOST_UNREACHABLE';
    const custom = 'host "n100" is only declared with an alternate address; retry with host=press-room-01';
    const result = toolError(code, 'no interface answered for 10.0.0.7', { address: '10.0.0.7' }, custom);
    expect(result.structuredContent.hint).toBe(custom);
    expect(result.content[0].text.endsWith(`\n→ ${custom}`)).toBe(true);
    expect(result.content[0].text.includes(DEFAULT_HINTS[code])).toBe(false);
  });

  // Detail and the safety-net hint are independent: a call site that takes the
  // trouble to attach a detail object must not have to write guidance as well.
  it('keeps the fallback hint alongside a detail object', () => {
    const code: ErrCode = 'TIMEOUT';
    const detail = { command: 'Get-Process', timeoutMs: 30000, host: 'n100' };
    const result = toolError(code, 'the command did not finish within its budget', detail);
    expect(result.structuredContent.detail).toEqual(detail);
    expect(result.structuredContent.hint).toBe(DEFAULT_HINTS[code]);
    expect(result.structuredContent.hint).toContain('timeoutMs');
  });
});
