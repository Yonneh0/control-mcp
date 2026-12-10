import { describe, it, expect } from 'vitest';
import {
  quoteShellArg,
  resolveKeyCode,
  knownKeyNames,
  inputText,
  setTextField,
  openUrl,
  inputKey,
  inputTap,
  inputSwipe,
  getSetting,
  putSetting,
  launchApp,
} from '../src/transports/adb.js';
import type { UiNode } from '../src/transports/adb.js';

// Sentry audit (cycle-5, lane: caller-controlled strings reaching shells).
// The adb lane's defining property (adb.ts:64-78): spawnAdb/spawnWait take an
// argv ARRAY, so nothing crosses a HOST shell; the injection surface is the
// DEVICE shell, and every caller string landing in `adb -s X shell <cmd>` is
// quoted with quoteShellArg or refused by a charset guard BEFORE the spawn.
//
// Only REJECTION paths are exercised here (they throw before any spawn) plus
// the pure functions. No adb binary is invoked, no device contacted.

const SERIAL = 'EMULATOR-5554'; // clearly-fake serial; RFC-5737-style invention

async function rejectsBadArgs(p: Promise<unknown>): Promise<void> {
  try {
    await p;
  } catch (e) {
    expect((e as { code?: string }).code, 'expected BAD_ARGS rejection').toBe('BAD_ARGS');
    return;
  }
  throw new Error('expected a BAD_ARGS rejection');
}

describe('quoteShellArg: the single device-side quoting form', () => {
  it('wraps verbatim in single quotes', () => {
    expect(quoteShellArg('$(reboot)')).toBe("'$(reboot)'");
    expect(quoteShellArg('a; b | c & d < e > f `g` "h"')).toBe("'a; b | c & d < e > f `g` \"h\"'");
  });
  it('spells an embedded single quote as close-escaped-reopen', () => {
    expect(quoteShellArg("a'b")).toBe("'a'\\''b'");
    // two embedded quotes -> the 4-char escape appears twice, inside the wrap
    expect(quoteShellArg("''")).toBe("'" + "'\\''" + "'\\''" + "'");
  });
  it('empty and newline stay inside the quotes', () => {
    expect(quoteShellArg('')).toBe("''");
    expect(quoteShellArg('a\nb')).toBe("'a\nb'");
  });
});

describe('resolveKeyCode: own-property lookup, no prototype reads', () => {
  it('maps known names case-insensitively with trim', () => {
    expect(resolveKeyCode('ENTER')).toBe(66);
    expect(resolveKeyCode('enter')).toBe(66);
    expect(resolveKeyCode('  tab  ')).toBe(61);
    expect(resolveKeyCode('dpad_center')).toBe(23);
  });
  it('pure digits are the raw code', () => {
    expect(resolveKeyCode('007')).toBe(7);
    expect(resolveKeyCode('1000')).toBe(1000);
  });
  it('inherited Object names answer null, never a function', () => {
    expect(resolveKeyCode('toString')).toBeNull();
    expect(resolveKeyCode('constructor')).toBeNull();
    expect(resolveKeyCode('valueOf')).toBeNull();
    expect(resolveKeyCode('__proto__')).toBeNull();
    expect(resolveKeyCode('hasOwnProperty')).toBeNull();
  });
  it('non-strings and unknown names answer null', () => {
    expect(resolveKeyCode(null as unknown as string)).toBeNull();
    expect(resolveKeyCode(undefined as unknown as string)).toBeNull();
    expect(resolveKeyCode('no_such_key')).toBeNull();
  });
  it('knownKeyNames lists the real key set', () => {
    const names = knownKeyNames();
    expect(names).toContain('enter');
    expect(names).toContain('delete');
    expect(names).not.toContain('toString');
  });
});

describe('typed-text charset guards (INPUT_SAFE) refuse before any spawn', () => {
  // INPUT_SAFE = /^(?!-)[A-Za-z0-9 ._-]+$/ (adb.ts:57): spaces become %s, so
  // no option-like fragment and no shell metacharacter can form a separate word.
  it('inputText refuses metacharacters, control chars, leading dash, empty', async () => {
    await rejectsBadArgs(inputText(SERIAL, 'bad;text'));
    await rejectsBadArgs(inputText(SERIAL, "a'b"));
    await rejectsBadArgs(inputText(SERIAL, 'a"b'));
    await rejectsBadArgs(inputText(SERIAL, 'a$b'));
    await rejectsBadArgs(inputText(SERIAL, 'a\nb'));
    await rejectsBadArgs(inputText(SERIAL, 'a\tb'));
    await rejectsBadArgs(inputText(SERIAL, '-lead'));
    await rejectsBadArgs(inputText(SERIAL, '--help'));
    await rejectsBadArgs(inputText(SERIAL, ''));
  });
  it('setTextField refuses the same class before tapping (node never touched)', async () => {
    const node = { centerX: 1, centerY: 2 } as unknown as UiNode;
    await rejectsBadArgs(setTextField(SERIAL, node, 'bad;text'));
    await rejectsBadArgs(setTextField(SERIAL, node, '-lead'));
    await rejectsBadArgs(setTextField(SERIAL, node, ''));
  });
});

describe('serial guards refuse flag smuggling before any spawn', () => {
  // needSerial rejects empty and leading '-' (adb.ts:223-235): a '-' serial
  // would otherwise sit in the `adb -s <serial>` slot as an option value.
  it('empty and leading-dash serials are refused by every entry point', async () => {
    await rejectsBadArgs(inputText('', 'hello'));
    await rejectsBadArgs(inputText('-x', 'hello'));
    await rejectsBadArgs(inputTap('-x', 1, 1));
    await rejectsBadArgs(inputSwipe('-x', 0, 0, 1, 1, 300));
    await rejectsBadArgs(inputKey('-x', 66));
    await rejectsBadArgs(getSetting('', 'global', 'airplane_mode_on'));
    await rejectsBadArgs(getSetting('-x', 'global', 'airplane_mode_on'));
    await rejectsBadArgs(launchApp('', 'com.example.app'));
    await rejectsBadArgs(launchApp('-x', 'com.example.app'));
  });
});

describe('coordinate and key-code range guards refuse before any spawn', () => {
  it('out-of-range tap coordinates are refused (0..65535)', async () => {
    await rejectsBadArgs(inputTap(SERIAL, -1, 0));
    await rejectsBadArgs(inputTap(SERIAL, 0, 65536));
  });
  it('out-of-range swipe duration is refused (1..60000)', async () => {
    await rejectsBadArgs(inputSwipe(SERIAL, 0, 0, 1, 1, 0));
    await rejectsBadArgs(inputSwipe(SERIAL, 0, 0, 1, 1, 60001));
  });
  it('out-of-range key codes are refused (0..1000)', async () => {
    await rejectsBadArgs(inputKey(SERIAL, -5));
    await rejectsBadArgs(inputKey(SERIAL, 1001));
  });
});

describe('settings namespace/key guards refuse before any spawn', () => {
  // needNs is an enum check and needKey is [A-Za-z0-9_.:]+ (adb.ts:912-924);
  // the VALUE of putSetting is arbitrary but quoteShellArg-wrapped (adb.ts:941),
  // so only the ns/key/serial slots are injection-shaped.
  it('a bogus namespace is refused', async () => {
    await rejectsBadArgs(getSetting(SERIAL, 'bogus' as never, 'airplane_mode_on'));
    await rejectsBadArgs(putSetting(SERIAL, 'bogus' as never, 'airplane_mode_on', '1'));
  });
  it('a key with shell metacharacters is refused', async () => {
    await rejectsBadArgs(getSetting(SERIAL, 'global', 'a;b'));
    await rejectsBadArgs(getSetting(SERIAL, 'global', 'a b'));
    await rejectsBadArgs(getSetting(SERIAL, 'global', "$(reboot)"));
    await rejectsBadArgs(putSetting(SERIAL, 'secure', 'a`b', 'x'));
  });
});

describe('openUrl: one quoted word, http(s) only, no quote/space smuggling', () => {
  it('refuses a single quote in the URL', async () => {
    await rejectsBadArgs(openUrl(SERIAL, "http://example.invalid/a'b"));
  });
  it('refuses whitespace and control characters', async () => {
    await rejectsBadArgs(openUrl(SERIAL, 'http://example.invalid/a b'));
    await rejectsBadArgs(openUrl(SERIAL, 'http://example.invalid/a\nb'));
    await rejectsBadArgs(openUrl(SERIAL, 'http://example.invalid/a\tb'));
  });
  it('refuses non-http(s) schemes', async () => {
    await rejectsBadArgs(openUrl(SERIAL, 'ftp://example.invalid/x'));
    await rejectsBadArgs(openUrl(SERIAL, 'file:///c:/windows/win.ini'));
    await rejectsBadArgs(openUrl(SERIAL, 'javascript:alert(1)'));
  });
  it('refuses a malformed browser package before the spawn', async () => {
    await rejectsBadArgs(openUrl(SERIAL, 'http://example.invalid/x', 'bad pkg'));
    await rejectsBadArgs(openUrl(SERIAL, 'http://example.invalid/x', 'com.example;rm'));
  });
});

describe('launchApp: package names are regex-validated before the spawn', () => {
  // PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/ (adb.ts:655)
  it('refuses malformed package names', async () => {
    await rejectsBadArgs(launchApp(SERIAL, ''));
    await rejectsBadArgs(launchApp(SERIAL, '1com.example'));
    await rejectsBadArgs(launchApp(SERIAL, 'com.example;rm -rf /'));
    await rejectsBadArgs(launchApp(SERIAL, 'com.example app'));
    await rejectsBadArgs(launchApp(SERIAL, 'com.example$HOME'));
  });
});