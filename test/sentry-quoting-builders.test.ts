import { describe, it, expect } from 'vitest';
import { psCommand, encodePs } from '../src/transports/windows.js';
import { buildGlobCommand, buildSearchCommand, applyPatch, shq } from '../src/transports/fileops.js';

// Sentry audit (cycle-5, lane: caller-controlled strings reaching shells).
// Characterization of the quoting layer I read at d1e5866: every caller string
// that lands in a remote shell must arrive quoted FOR THAT SHELL, and the
// Windows path removes the quoting layer entirely via -EncodedCommand.
// These tests decode the generated commands and assert the caller text is
// verbatim data inside a literal — never syntax. Pure functions only: no
// transport, no process, no network.

function decodePs(cmd: string): string {
  const m = /-EncodedCommand\s+([A-Za-z0-9+/=]+)/.exec(cmd);
  expect(m, 'psCommand output must carry an -EncodedCommand payload').not.toBeNull();
  return Buffer.from(m![1], 'base64').toString('utf16le');
}

function expectBadArgs(fn: () => unknown): void {
  try {
    fn();
  } catch (e) {
    expect((e as { code?: string }).code, `expected BAD_ARGS from ${String(fn)}`).toBe('BAD_ARGS');
    return;
  }
  throw new Error('expected a BAD_ARGS throw');
}

describe('psCommand: -EncodedCommand removes the quoting layer', () => {
  it('round-trips a script full of quoting hazards losslessly', () => {
    const script = 'Write-Output "a\'b`c$(d)`ne"\nif ($x -eq \'q\') { Get-Service } # é中🕺\n';
    const cmd = psCommand(script);
    expect(cmd).toMatch(/^powershell -NoProfile -NonInteractive -EncodedCommand /);
    expect(decodePs(cmd)).toBe(script);
  });
  it('the emitted command is pure ASCII base64 — no caller text survives raw', () => {
    const script = "Write-Output 'semi;colon & pipe | $(reboot) `tick` \"quote\"'";
    const cmd = psCommand(script);
    expect(cmd).toMatch(/^[\x00-\x7f]*$/);
    expect(cmd).not.toContain('reboot');
    expect(cmd).not.toContain('semi');
    expect(encodePs(script)).toMatch(/^[A-Za-z0-9+/=]+$/);
  });
});

describe('buildGlobCommand: caller pattern/root land inside quoted literals', () => {
  it('windows: pattern is verbatim inside a single-quoted PS literal (psq)', () => {
    const pattern = 'a`b$c;d|e\nf';
    const cmd = buildGlobCommand('windows', { root: 'C:\\data', pattern, filesOnly: true, maxResults: 5 });
    const script = decodePs(cmd);
    // no '/' or '**' in the pattern -> patternW === pattern; psq wraps verbatim
    expect(script).toContain(`'${pattern}'`);
    expect(script).toContain("-like ($rl + '\\' + '");
    // the root is resolved via -LiteralPath, quoted too
    expect(script).toContain("Resolve-Path -LiteralPath 'C:\\data'");
  });
  it('windows: a single quote in the pattern is doubled, never escaped-open', () => {
    const cmd = buildGlobCommand('windows', { root: 'C:\\data', pattern: "a'b", filesOnly: true, maxResults: 5 });
    expect(decodePs(cmd)).toContain("'a''b'");
  });
  it('linux: a leading-dash root gets the ./ guard and every operand is shq quoted', () => {
    const cmd = buildGlobCommand('linux', { root: '-data', pattern: 'x**/y', filesOnly: true, maxResults: 5 });
    // '**/' collapses to '*' for find -path; './' guard for the leading dash
    expect(cmd).toContain("find './-data' -type f -path './-data/x*/y' -printf '%T@\\t%p\\0' 2>/dev/null");
  });
  it('linux: an absolute root is used as-is, still quoted', () => {
    const cmd = buildGlobCommand('linux', { root: '/var/log', pattern: '*.log', filesOnly: true, maxResults: 5 });
    expect(cmd).toContain("find '/var/log' -type f -path '/var/log/*.log'");
  });
  it('linux: shell metacharacters in the pattern stay data inside quotes', () => {
    const cmd = buildGlobCommand('linux', { root: '/var/log', pattern: 'x$(reboot)y', filesOnly: true, maxResults: 5 });
    expect(cmd).toContain("'/var/log/x$(reboot)y'");
  });
  it('refuses NUL, empty pattern, and non-positive/non-integer caps before building', () => {
    expectBadArgs(() => buildGlobCommand('linux', { root: '/a\0b', pattern: 'x', filesOnly: true, maxResults: 5 }));
    expectBadArgs(() => buildGlobCommand('windows', { root: '/a', pattern: '', filesOnly: true, maxResults: 5 }));
    expectBadArgs(() => buildGlobCommand('linux', { root: '/a', pattern: 'x', filesOnly: true, maxResults: 0 }));
    expectBadArgs(() => buildGlobCommand('linux', { root: '/a', pattern: 'x', filesOnly: true, maxResults: -5 }));
    expectBadArgs(() => buildGlobCommand('linux', { root: '/a', pattern: 'x', filesOnly: true, maxResults: 1.5 }));
    expectBadArgs(() => buildGlobCommand('linux', { root: '/a', pattern: 'x', filesOnly: true, maxResults: Number.MAX_SAFE_INTEGER + 2 }));
  });
});

describe('buildSearchCommand: option-binding and quoting', () => {
  it('linux: a leading-dash pattern binds via -e and a leading-dash root via --', () => {
    const cmd = buildSearchCommand('linux', { root: '-r', pattern: '-vn', maxResults: 10 });
    expect(cmd).toContain("-e '-vn'");
    expect(cmd).toContain("-- '-r'");
    expect(cmd).not.toContain('-E -vn'); // the pattern must never sit bare after -E
  });
  it('linux: include is a single shq-quoted --include= token', () => {
    const cmd = buildSearchCommand('linux', { root: '/var/log', pattern: 'alpha', include: '*.ts', maxResults: 10 });
    expect(cmd).toContain("grep -rnI --color=never --exclude-dir=.git -E 'alpha' '--include=*.ts' '/var/log'");
  });
  it('linux: the ordinary command line stays byte-simple (no -e/-- when unneeded)', () => {
    const cmd = buildSearchCommand('linux', { root: '/var/log', pattern: 'alpha', maxResults: 10 });
    expect(cmd).toBe("grep -rnI --color=never --exclude-dir=.git -E 'alpha' '/var/log'");
  });
  it('windows: pattern is psq-quoted into BOTH the regex pre-validation and Select-String', () => {
    const cmd = buildSearchCommand('windows', { root: 'C:\\src', pattern: 'a`b$c', maxResults: 10 });
    const script = decodePs(cmd);
    expect(script).toContain("[System.Text.RegularExpressions.Regex]::new('a`b$c')");
    expect(script).toContain("Select-String -Pattern 'a`b$c'");
    expect(script).toContain('exit 2'); // invalid-regex guard maps to REMOTE_ERROR, not "0 matches"
    expect(script).toContain("Get-ChildItem -LiteralPath 'C:\\src'");
  });
  it('windows: include filter is psq-quoted', () => {
    const cmd = buildSearchCommand('windows', { root: 'C:\\src', pattern: 'x', include: "a'b", maxResults: 10 });
    expect(decodePs(cmd)).toContain("-like 'a''b'");
  });
  it('refuses NUL in root/include', () => {
    expectBadArgs(() => buildSearchCommand('linux', { root: '/a\0b', pattern: 'x', maxResults: 10 }));
    expectBadArgs(() => buildSearchCommand('linux', { root: '/a', pattern: 'x', include: '*.t\0s', maxResults: 10 }));
  });
});

describe('shq: the POSIX single-quote form', () => {
  it('wraps verbatim and spells embedded single quotes as close-escaped-reopen', () => {
    expect(shq('$(reboot)')).toBe("'$(reboot)'");
    expect(shq("a'b")).toBe("'a'\\''b'");
    expect(shq('')).toBe("''");
    expect(shq('a\nb')).toBe("'a\nb'");
    expect(shq('semi;colon & pipe | < > ( ) `tick` "dq"')).toBe("'semi;colon & pipe | < > ( ) `tick` \"dq\"'");
  });
});

describe('applyPatch: literal replacement and all-validate-before-apply', () => {
  it('a replacement containing $&-style tokens stays literal', () => {
    const r = applyPatch('aa', [{ oldString: 'a', newString: '$&', replaceAll: true }]);
    expect(r.newText).toBe('$&$&');
  });
  it('an ambiguous oldString without replaceAll refuses the whole patch (documented contract)', () => {
    // Measured contract, in the code since this function was introduced
    // (dae97c1) and documented in the file_patch tool description: each
    // oldString must match exactly once unless replaceAll:true; an ambiguous
    // match refuses instead of guessing which occurrence to rewrite. The
    // earlier draft of this test expected first-occurrence replacement
    // ('baa'), which the implementation has never done — a broken
    // characterization, not a code defect. The ratchet now pins the refusal.
    try {
      applyPatch('aaa', [{ oldString: 'a', newString: 'b' }]);
    } catch (e) {
      expect((e as { code?: string }).code, 'expected a BAD_ARGS refusal').toBe('BAD_ARGS');
      expect((e as Error).message).toContain('ambiguous');
      return;
    }
    throw new Error('expected a BAD_ARGS refusal for the ambiguous oldString');
  });
  it('a unique oldString is replaced without replaceAll', () => {
    // The complement of the refusal ratchet: an exactly-once match applies.
    expect(applyPatch('aab', [{ oldString: 'b', newString: 'c' }]).newText).toBe('aac');
  });
  it('a bad edit late in the list applies nothing (no half-patched result)', () => {
    expect(() => applyPatch('x', [
      { oldString: 'x', newString: 'y' },
      { oldString: 'zzz', newString: 'w' },
    ])).toThrow();
  });
  it('an oldString with zero occurrences is refused (exactly-one rule)', () => {
    expect(() => applyPatch('abc', [{ oldString: 'zzz', newString: 'w' }])).toThrow();
  });
});