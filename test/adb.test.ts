// adb.test.ts — the adb transport's one test file: pure parsers (UI hierarchy,
// ls / now-playing / battery / power-dump), key and preset tables, shell
// quoting + charset guards, the stubbed-child_process behavior pins (hardening
// suite and listDevices failure honesty), adb path resolution, exec output
// preview, and the refusal-surface safety pins. Merged from adb / adb-exec-
// output / adb-path / adb-state / sentry-adb-safety / adb-hardening / adb-
// listdevices; every case title preserved verbatim. adb-hardening's
// child_process stub is a strict superset of adb-listdevices's (same emitter/
// spawn core plus onCall), so it is the file's single mock — converted to an
// importOriginal spread so modules elsewhere in the import graph that
// destructure other child_process exports (registry -> netprobe's execFile)
// keep the real implementations. adb-listdevices's duplicate Script/h/mock/
// beforeEach were dropped; its suite runs against the shared stub, whose
// default script ({ code: 0 }) is behaviorally identical to the {} default it
// had (exitCode 0, no output, either way).
import { describe, it, expect, beforeEach, afterAll, vi } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { outputPreview } from '../src/tools/registry.js';
import { adbCandidatePaths, resolveAdbBin } from '../src/transports/adbPath.js';
import {
  dumpUi,
  findUiNodes,
  getSetting,
  inputKey,
  inputSwipe,
  inputTap,
  inputText,
  knownKeyNames,
  launchApp,
  listApps,
  listDevices,
  listDir,
  mediaControl,
  openUrl,
  parseBatteryDump,
  parseDataFreeMb,
  parseLsLines,
  parseNowPlaying,
  parsePowerDump,
  parseUiHierarchy,
  putSetting,
  pullFile,
  pushFile,
  quoteShellArg,
  recordScreen,
  resolveKeyCode,
  runUiPreset,
  screencapPng,
  setTextField,
  UI_PRESETS,
  type AppsScope,
  type SettingsNs,
  type UiNode,
  type UiPreset,
} from '../src/transports/adb.js';

describe('parseUiHierarchy', () => {
  const xml = `<?xml version='1.0' encoding='UTF-8' standalone='yes' ?>
<hierarchy rotation="0">
  <node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="com.foo" content-desc="" clickable="false" enabled="true" scrollable="false" bounds="[0,0][1080,2400]">
    <node index="0" text="" resource-id="com.foo:id/switch" class="android.widget.ImageButton" package="com.foo" content-desc="Switch to front camera" clickable="true" enabled="true" scrollable="false" bounds="[804,1888][1008,2092]" />
    <node index="1" text="Galaxy Bells" resource-id="" class="android.widget.TextView" package="com.foo" content-desc="" clickable="false" enabled="true" scrollable="false" bounds="[100,500][900,600]" />
  </node>
</hierarchy>`;

  it('parses every node with its key attributes', () => {
    const nodes = parseUiHierarchy(xml);
    expect(nodes).toHaveLength(3);
    const frame = nodes[0];
    expect(frame.className).toBe('android.widget.FrameLayout');
    expect(frame.bounds).toEqual({ x1: 0, y1: 0, x2: 1080, y2: 2400 });
    expect(frame.centerX).toBe(540);
    expect(frame.centerY).toBe(1200);
    expect(frame.clickable).toBe(false);
  });

  it('reads content-desc, resource-id and clickable on a leaf', () => {
    const btn = parseUiHierarchy(xml).find((n) => n.resourceId === 'com.foo:id/switch');
    expect(btn).toBeDefined();
    expect(btn!.desc).toBe('Switch to front camera');
    expect(btn!.clickable).toBe(true);
    expect(btn!.centerX).toBe(906);
    expect(btn!.centerY).toBe(1990);
  });

  it('tracks tree depth (parent 0, its children 1)', () => {
    const nodes = parseUiHierarchy(xml);
    expect(nodes[0].depth).toBe(0);
    expect(nodes[1].depth).toBe(1);
    expect(nodes[2].depth).toBe(1);
  });

  it('unescapes XML entities inside attribute values', () => {
    const esc = `<node text="a &gt; b &amp; c &lt; d" content-desc="" resource-id="" class="X" package="p" bounds="[0,0][1,1]" />`;
    const [n] = parseUiHierarchy(esc);
    expect(n.text).toBe('a > b & c < d');
  });

  it('drops nodes with no parsable bounds', () => {
    const bad = `<node text="ok" bounds="" class="X" package="p" /><node text="keep" bounds="[5,5][6,6]" class="X" package="p" />`;
    const nodes = parseUiHierarchy(bad);
    expect(nodes).toHaveLength(1);
    expect(nodes[0].text).toBe('keep');
  });
});

describe('findUiNodes', () => {
  const nodes = parseUiHierarchy(`
    <node text="Photo" resource-id="com.c:id/photo" content-desc="Take photo" class="android.widget.Button" clickable="true" bounds="[0,0][10,10]" />
    <node text="Photos" resource-id="com.c:id/grid" content-desc="" class="android.widget.TextView" clickable="false" bounds="[0,0][20,20]" />
    <node text="" resource-id="" content-desc="Switch to rear camera" class="android.widget.ImageButton" clickable="true" bounds="[30,30][40,40]" />`);

  it('substring (contains) matches case-insensitively', () => {
    const m = findUiNodes(nodes, { text: 'photo', contains: true });
    expect(m).toHaveLength(2); // Photo and Photos
  });

  it('exact match does not over-match', () => {
    const m = findUiNodes(nodes, { text: 'photo', contains: false });
    expect(m).toHaveLength(1);
    expect(m[0].text).toBe('Photo');
  });

  it('matches on content-desc and resource-id', () => {
    expect(findUiNodes(nodes, { desc: 'switch to rear', contains: true })).toHaveLength(1);
    expect(findUiNodes(nodes, { id: 'com.c:id/grid', contains: false })).toHaveLength(1);
  });

  it('returns nothing without a discriminator', () => {
    expect(findUiNodes(nodes, { contains: true })).toHaveLength(0);
  });
});

describe('resolveKeyCode / knownKeyNames', () => {
  it('resolves named keys case-insensitively', () => {
    expect(resolveKeyCode('home')).toBe(3);
    expect(resolveKeyCode('MEDIA_PLAY')).toBe(126);
    expect(resolveKeyCode(' back ')).toBe(4);
  });
  it('accepts a raw numeric code and rejects junk', () => {
    expect(resolveKeyCode('27')).toBe(27);
    expect(resolveKeyCode('not-a-key')).toBeNull();
  });
  it('knownKeyNames advertises the core navigation keys', () => {
    for (const k of ['home', 'back', 'recents', 'enter', 'media_play_pause']) {
      expect(knownKeyNames()).toContain(k);
    }
  });
});

describe('parseLsLines', () => {
  const out = `total 12
drwxr-xr-x 2 u0_a100 media_rw 4096 2026-11-22 18:10 Camera
-rw-rw---- 1 u0_a100 media_rw 889929 2026-11-22 18:10 photo.jpg
lrwxrwxrwx 1 shell shell 11 2026-11-22 18:10 link -> /data/link
-rw-r--r-- 1 shell shell 3 2026-11-22 18:10 name with spaces.txt`;

  it('skips the total line and classifies entries', () => {
    const e = parseLsLines(out);
    expect(e).toHaveLength(4);
    expect(e[0]).toMatchObject({ name: 'Camera', type: 'dir', size: 4096 });
    expect(e[1]).toMatchObject({ name: 'photo.jpg', type: 'file', size: 889929 });
    expect(e[1].mtime).toBe('2026-11-22 18:10');
  });

  it('detects symlinks and strips the arrow, preserving spaces in names', () => {
    const e = parseLsLines(out);
    expect(e[2]).toMatchObject({ name: 'link', type: 'link' });
    expect(e[3]).toMatchObject({ name: 'name with spaces.txt', type: 'file', size: 3 });
  });

  it('returns empty for non-ls output', () => {
    expect(parseLsLines('No such file or directory')).toHaveLength(0);
  });
});

describe('parseNowPlaying', () => {
  it('detects a playing session and decodes metadata', () => {
    const np = parseNowPlaying(`
      Sessions Stack - have 1 sessions:
        com.spotify.music /MediaSession (userId=0)
          ownerUid=10123 ownerPid=4567 packages=com.spotify.music
          PlaybackState {state=3, position=1000, actions=...}
          metadata: description=Midnight Drive; artist=The Testers; album=Dummy`);
    expect(np.active).toBe(true);
    expect(np.state).toBe('3');
    expect(np.title).toBe('Midnight Drive');
    expect(np.artist).toBe('The Testers');
    expect(np.package).toBe('com.spotify.music');
  });

  it('reports inactive when nothing is playing', () => {
    const np = parseNowPlaying('Sessions Stack - have 0 sessions:\n');
    expect(np.active).toBe(false);
    expect(np.title).toBeUndefined();
  });

  it('never throws on garbage input', () => {
    expect(() => parseNowPlaying('??? random \n stuff')).not.toThrow();
  });
});

describe('UI presets', () => {
  it('advertises the camera and navigation presets', () => {
    for (const p of ['home', 'back', 'recents', 'camera_front', 'camera_rear']) {
      expect(UI_PRESETS).toContain(p);
    }
  });

  it('rejects an empty serial before touching the device (fail-safe)', async () => {
    await expect(runUiPreset('', 'home')).rejects.toThrow(/serial/);
  });
});


// Regression for the S21 "I can't read it" failure: `adb_exec` built its tool
// TEXT line as just `adb exec <serial>: exit <code>` and left stdout only in
// structuredContent. Any caller that reads the text (the common case — many MCP
// clients render text only) therefore concluded a successful command produced
// nothing. The tool must append the same stdout/stderr preview that the SSH
// `exec` tool has, so an adb result is never less readable than an ssh one.
// These cases pass the ADB result shape (stdout/stderr/code, no `timedOut`) to
// pin that the shared helper works for it too.
describe('outputPreview carries stdout in the text line', () => {
  it('shows stdout on a successful adb-style result (no timedOut field)', () => {
    const t = outputPreview({ stdout: 'up 3 days, 4 min\nMem: 4.5G used', stderr: '', code: 0 });
    expect(t).toContain('stdout: up 3 days, 4 min');
  });
  it('leads with stderr on failure but still shows stdout', () => {
    const t = outputPreview({ stdout: 'partial out', stderr: 'dumpsys: not found', code: 1 });
    expect(t).toContain('stderr: dumpsys: not found');
    expect(t).toContain('stdout: partial out');
  });
  it('adds nothing when a clean exit produced no output', () => {
    expect(outputPreview({ stdout: '   ', stderr: '', code: 0 })).toBe('');
  });
  it('bounds very long output rather than dropping it', () => {
    const t = outputPreview({ stdout: 'x'.repeat(5000), stderr: '', code: 0 });
    expect(t).toContain('stdout: ');
    expect(t.length).toBeLessThan(1300);
  });
});


// Pure: inject env + exists + platform + home. No real FS, no device, no PATH.
const existsSet = (paths: string[]): ((p: string) => boolean) => (p) => paths.includes(p);

describe('adbCandidatePaths', () => {
  it('puts the explicit override first and appends SDK roots', () => {
    const c = adbCandidatePaths({ CONTROL_MCP_ADB_PATH: '/opt/custom/adb', ANDROID_HOME: '/home/u/Android/Sdk' }, 'linux', '/home/u');
    expect(c[0]).toBe('/opt/custom/adb');
    expect(c).toContain('/home/u/Android/Sdk/platform-tools/adb');
  });

  it('uses adb.exe on win32 and probes LOCALAPPDATA', () => {
    const c = adbCandidatePaths({ LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local', PROGRAMFILES: 'C:\\Program Files' }, 'win32', 'C:\\Users\\u');
    expect(c.every((p) => p.endsWith('adb.exe'))).toBe(true);
    expect(c).toContain('C:\\Users\\u\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe');
  });
});

describe('resolveAdbBin', () => {
  it('prefers an existing CONTROL_MCP_ADB_PATH and reports source=env', () => {
    const r = resolveAdbBin({ CONTROL_MCP_ADB_PATH: '/opt/custom/adb' }, existsSet(['/opt/custom/adb']), 'linux', '/home/u');
    expect(r.bin).toBe('/opt/custom/adb');
    expect(r.source).toBe('env');
  });

  it('falls back to an existing SDK-root binary and reports source=sdk', () => {
    const r = resolveAdbBin({ ANDROID_HOME: '/home/u/Android/Sdk' }, existsSet(['/home/u/Android/Sdk/platform-tools/adb']), 'linux', '/home/u');
    expect(r.bin).toBe('/home/u/Android/Sdk/platform-tools/adb');
    expect(r.source).toBe('sdk');
  });

  it('resolves a well-known win32 SDK location not derived from env roots', () => {
    const found = 'C:\\Users\\u\\AppData\\Local\\Android\\Sdk\\platform-tools\\adb.exe';
    const r = resolveAdbBin({ LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local' }, existsSet([found]), 'win32', 'C:\\Users\\u');
    expect(r.bin).toBe(found);
    expect(r.source).toBe('sdk');
  });

  it('with no candidate present returns the bare name (PATH resolution) and honestly lists what it checked', () => {
    const r = resolveAdbBin({ ANDROID_HOME: '/nope/Sdk' }, existsSet([]), 'linux', '/home/u');
    expect(r.bin).toBe('adb');
    expect(r.source).toBe('path');
    // The env path was still probed and is reported — never silently skipped.
    expect(r.checked).toContain('/nope/Sdk/platform-tools/adb');
  });

  it('when the override is set but missing, keeps searching and reports it in checked', () => {
    const sdk = '/home/u/Android/Sdk/platform-tools/adb';
    const r = resolveAdbBin({ CONTROL_MCP_ADB_PATH: '/absent/adb', ANDROID_HOME: '/home/u/Android/Sdk' }, existsSet([sdk]), 'linux', '/home/u');
    expect(r.bin).toBe(sdk);
    expect(r.source).toBe('sdk');
    expect(r.checked).toContain('/absent/adb');
  });
});


// NOTE: deviceState() itself is deliberately NOT tested here — it spawns real
// `adb -s <serial> shell dumpsys/settings/df` processes and needs a connected
// device, which the pure test suite never touches. These tests cover only the
// pure parsers over captured, realistic device output.

describe('parseBatteryDump', () => {
  const full = `Current Battery Service state:
  AC powered: true
  USB powered: false
  Wireless powered: false
  Max charging current: 500000
  time: 20261123_053012
  status: 2
  health: 2
  present: true
  plugged: 1
  level: 87
  scale: 100
  voltage: 4150
  temperature: 291
  technology: Li-ion`;

  it('reads level/status/plugged/temperature from a real dumpsys battery block', () => {
    expect(parseBatteryDump(full)).toEqual({
      level: 87,
      status: 'charging',
      plugged: 'ac',
      temperatureC: 29.1,
    });
  });

  it('leaves plugged null when the block has no plugged: line (not inferred from AC powered)', () => {
    const out = full.replace(/^  plugged: 1\n/m, '');
    expect(parseBatteryDump(out).plugged).toBeNull();
  });

  it('returns null level when the level line is absent (never defaults)', () => {
    const out = `Current Battery Service state:
  status: 3
  health: 2
  scale: 100
  temperature: 250`;
    expect(parseBatteryDump(out)).toEqual({ level: null, status: 'discharging', plugged: null, temperatureC: 25 });
  });

  it('maps every documented status and plugged code, and surfaces unknowns verbatim', () => {
    expect(parseBatteryDump('  status: 1').status).toBe('unknown');
    expect(parseBatteryDump('  status: 4').status).toBe('not-charging');
    expect(parseBatteryDump('  status: 5').status).toBe('full');
    expect(parseBatteryDump('  status: 9').status).toBe('9'); // unmapped code, not folded into 'unknown'
    expect(parseBatteryDump('  plugged: 0').plugged).toBe('none');
    expect(parseBatteryDump('  plugged: 2').plugged).toBe('usb');
    expect(parseBatteryDump('  plugged: 4').plugged).toBe('wireless');
    expect(parseBatteryDump('  plugged: 3').plugged).toBe('other');
  });

  it('clamps an out-of-range level and rejects non-numeric values with null', () => {
    expect(parseBatteryDump('  level: 150').level).toBe(100);
    expect(parseBatteryDump('  level: -3').level).toBe(0);
    expect(parseBatteryDump('  level: N/A').level).toBeNull();
  });

  it('never throws on garbage input', () => {
    expect(parseBatteryDump('??? not a battery dump')).toEqual({ level: null, status: null, plugged: null, temperatureC: null });
  });
});

describe('parsePowerDump', () => {
  const awake = `USER ACTIVITY [power] (current):
  mWakefulness=Awake
  mWakefulnessChanging=false
  mIsPowered=true
  mStayOn=false
  mScreenOn=true
  mScreenBrightnessBoostInProgress=false
Display Power: com.android.server.display.DisplayManagerService@1a2b3c4`;

  it('reads an Awake block with mWakefulness and mScreenOn', () => {
    const p = parsePowerDump(awake);
    expect(p.wakefulness).toBe('Awake');
    expect(p.screenOn).toBe(true);
    expect(p.doze).toBeNull();
  });

  it('reads a Dozing block (wakefulness, screen off, doze state)', () => {
    const dozing = `  mWakefulness=Dozing
  mScreenOn=false
Doze: dozing`;
    const p = parsePowerDump(dozing);
    expect(p.wakefulness).toBe('Dozing');
    expect(p.screenOn).toBe(false);
    expect(p.doze).toBe('dozing');
  });

  it('falls back to "Display Power: state=ON|OFF" when mScreenOn is absent', () => {
    expect(parsePowerDump('  mWakefulness=Asleep\nDisplay Power: state=OFF').screenOn).toBe(false);
    expect(parsePowerDump('Display Power: state=ON').screenOn).toBe(true);
    expect(parsePowerDump('Display Power: state=ON').wakefulness).toBeNull();
  });

  it('leaves screenOn null for a Display Power state that is not a boolean ON/OFF', () => {
    // DOZING/INTERACTIVE/DIM are not a screen on/off fact; no guessing.
    expect(parsePowerDump('Display Power: state=DOZING').screenOn).toBeNull();
  });

  it('reports null for every field when no marker is present (no fabrication)', () => {
    const none = `Power Manager State:
  mInteractive=true
  mBootCompleted=true
  mSendDreamingStateInDoze=true`;
    expect(parsePowerDump(none)).toEqual({ wakefulness: null, screenOn: null, doze: null });
  });

  it('captures mDozeState and ignores near-neighbour keys', () => {
    expect(parsePowerDump('  mDozeState=1').doze).toBe('1');
    // mWakefulnessChanging=false must not be read as the wakefulness value.
    expect(parsePowerDump('  mWakefulnessChanging=false').wakefulness).toBeNull();
  });

  it('never throws on garbage input', () => {
    expect(parsePowerDump('??? random')).toEqual({ wakefulness: null, screenOn: null, doze: null });
  });
});

describe('parseDataFreeMb', () => {
  const toybox = `Filesystem       1K-blocks    Used Available Use% Mounted on
/dev/block/dm-50 238685280 197788560  40896720  83% /data
/dev/fuse        238685280 197788560  40896720  83% /storage/emulated/0`;

  it('converts the 1K-block Available column of the /data row to MB', () => {
    // 40896720 KiB * 1024 = 41,878,241,280 B -> 41878 MB
    expect(parseDataFreeMb(toybox)).toBe(41878);
  });

  it('returns null when no /data row exists', () => {
    const out = `Filesystem       1K-blocks    Used Available Use% Mounted on
/dev/block/dm-0   655360   300000   355360  46% /`;
    expect(parseDataFreeMb(out)).toBeNull();
  });

  it('handles a human-readable suffixed value (5.2G = 5.2 * 1024^3 bytes)', () => {
    const out = `Filesystem      Size  Used Avail Use% Mounted on
/dev/block/dm-50  228G   189G  5.2G  84% /data`;
    // 5.2 * 1073741824 = 5,583,457,484.8 B -> 5583 MB
    expect(parseDataFreeMb(out)).toBe(5583);
  });

  it('handles suffixed M values and an exact 0', () => {
    expect(parseDataFreeMb('/dev/block/dm-50 100 90 2.1M  45% /data')).toBe(2); // 2,202,009.6 B
    expect(parseDataFreeMb('/dev/block/dm-50 100 100 0  100% /data')).toBe(0);
  });

  it('uses the single returned filesystem for `df /data` when the mount is labeled oddly (real S21)', () => {
    // Captured from a physical Galaxy S21: `df /data` returns one row whose mount
    // is a /storage path, not /data. With assumeTarget the Available column IS
    // the /data filesystem's free space; strict mode still returns null.
    const s21 = `Filesystem       1K-blocks     Used Available Use% Mounted on
/dev/block/dm-52 234947548 42807004 192009472  19% /storage/emulated/0/Android/obb`;
    expect(parseDataFreeMb(s21, true)).toBe(196618); // 192009472 KiB * 1024 / 1e6
    expect(parseDataFreeMb(s21)).toBeNull(); // strict: no /data label
  });

  it('null (not 0) for unparsable Available, headers only, and garbage', () => {
    expect(parseDataFreeMb('/dev/block/dm-50 100 90 -  90% /data')).toBeNull();
    expect(parseDataFreeMb('Filesystem       1K-blocks    Used Available Use% Mounted on')).toBeNull();
    expect(parseDataFreeMb('df: /data: Permission denied')).toBeNull();
    expect(parseDataFreeMb('')).toBeNull();
  });
});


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

// ===========================================================================
// Input + quoting hardening for src/transports/adb.ts.
//
// Why this suite asserts on argv: spawnAdb/spawnWait take an argv ARRAY, so
// nothing in adb.ts ever passes through the HOST shell (cmd.exe / sh). The
// injection surface is the DEVICE: `adb -s <serial> shell <cmd>` hands <cmd>
// verbatim to the device's /system/bin/sh. So every test here stubs
// node:child_process (no adb binary, no device is ever touched), captures the
// exact argv handed to spawn, and re-parses the device-side command string with
// a minimal POSIX tokenizer to prove a caller-supplied payload cannot become a
// separate word, an option, or a second command.
//
// Anything only observable against real hardware (whether the device `input`
// tool turns %s back into a space, whether dumpsys formats match, whether a
// PTY rewrites LF as CRLF) is labelled unverified in the report, never asserted.
// ===========================================================================


// --- stubbed child_process ---------------------------------------------------

interface Script {
  stdout?: string | Buffer;
  stderr?: string | Buffer;
  code?: number | null;
  signal?: string | null;
  spawnError?: { message: string; code?: string };
  // Side effect standing in for the adb child itself (e.g. `adb pull` writing
  // the local file). Receives the argv slice passed to spawn.
  onCall?: (args: string[]) => void;
}

const h = vi.hoisted(() => ({
  calls: [] as { cmd: string; args: string[] }[],
  script: {} as any,
}));

vi.mock('node:child_process', async (importOriginal) => {
  const orig = await importOriginal<typeof import('node:child_process')>();
  type Fn = (...args: any[]) => void;
  // Tiny emitter: enough for stdout/stderr 'data' and child 'error'/'close'.
  const make = () => {
    const map = new Map<string, Fn[]>();
    return {
      on(name: string, fn: Fn) {
        map.set(name, [...(map.get(name) ?? []), fn]);
      },
      once(name: string, fn: Fn) {
        const wrapped: Fn = (...a) => {
          map.set(name, (map.get(name) ?? []).filter((x) => x !== wrapped));
          fn(...a);
        };
        map.set(name, [...(map.get(name) ?? []), wrapped]);
      },
      emit(name: string, ...args: any[]) {
        for (const fn of [...(map.get(name) ?? [])]) fn(...args);
      },
    };
  };
  const spawn = (cmd: string, args: string[] = [], _opts: unknown = {}): any => {
    const child: any = make();
    const out = make();
    const err = make();
    child.stdout = out;
    child.stderr = err;
    child.exitCode = null;
    child.signalCode = null;
    child.kill = () => true;
    h.calls.push({ cmd, args });
    const script: Script = h.script ?? {};
    // Deferred so the caller has attached its listeners first.
    setImmediate(() => {
      try {
        script.onCall?.(args);
      } catch (e) {
        err.emit('data', Buffer.from(`onCall failed: ${(e as Error).message}`));
      }
      if (script.spawnError) {
        const e: any = new Error(script.spawnError.message);
        if (script.spawnError.code) e.code = script.spawnError.code;
        child.emit('error', e);
        return;
      }
      if (script.stdout !== undefined) {
        out.emit('data', Buffer.isBuffer(script.stdout) ? script.stdout : Buffer.from(String(script.stdout)));
      }
      if (script.stderr !== undefined) {
        err.emit('data', Buffer.isBuffer(script.stderr) ? script.stderr : Buffer.from(String(script.stderr)));
      }
      child.exitCode = script.code === undefined ? 0 : script.code;
      child.signalCode = script.signal ?? null;
      child.emit('close');
    });
    return child;
  };
  return {
    ...orig,
    spawn,
    default: { ...((orig as unknown as { default?: Record<string, unknown> }).default ?? {}), spawn },
  };
});

beforeEach(() => {
  h.calls.length = 0;
  h.script = { code: 0 };
});

// --- assertion helpers -------------------------------------------------------

/** Every device-side shell string handed to `adb ... shell <cmd>`. */
function shellStrings(): string[] {
  return h.calls.filter((c) => c.args.includes('shell')).map((c) => c.args[c.args.indexOf('shell') + 1] ?? '');
}

function lastShell(): string {
  const s = shellStrings();
  if (s.length === 0) throw new Error('no adb shell call was made');
  return s[s.length - 1];
}

/** The rejection value of a call expected to fail, or a thrown test error. */
async function rejection(fn: () => Promise<unknown>): Promise<any> {
  try {
    await fn();
  } catch (e) {
    return e;
  }
  throw new Error('expected the call to reject, but it resolved');
}

/** `label -> CODE` for each case, so a failing loop prints every case. */
async function codesOf(cases: Record<string, () => Promise<unknown>>): Promise<string[]> {
  const out: string[] = [];
  for (const [label, fn] of Object.entries(cases)) {
    let code = 'RESOLVED';
    try {
      await fn();
    } catch (e: any) {
      code = String(e?.code ?? e?.name ?? 'THREW');
    }
    out.push(`${JSON.stringify(label)} -> ${code}`);
  }
  return out;
}

const allBad = (cases: Record<string, unknown>): string[] => Object.keys(cases).map((k) => `${JSON.stringify(k)} -> BAD_ARGS`);

/**
 * Minimal POSIX-sh word splitter, used to prove quoting is correct.
 * Handles 'single quotes', "double quotes" with \" \\ escapes, and backslash
 * escapes outside quotes — including the `'\''` idiom (close quote, escaped
 * quote, reopen quote) that quoteShellArg produces. Reports the metacharacters
 * that appear UNQUOTED (; & | < > ( ) and the expansion chars $ and backtick),
 * i.e. exactly the set that could turn a payload into a new word or a second
 * command on the device. Globs (* ? [ ]) are deliberately not flagged, because
 * dumpUi's own `rm -f <glob>` cleanup relies on one.
 */
function splitShell(cmd: string): { words: string[]; metachars: string[] } {
  const words: string[] = [];
  const metachars: string[] = [];
  let cur = '';
  let started = false;
  let i = 0;
  const flush = () => {
    if (started) {
      words.push(cur);
      cur = '';
      started = false;
    }
  };
  while (i < cmd.length) {
    const c = cmd[i];
    if (c === ' ' || c === '\t' || c === '\n' || c === '\r') {
      flush();
      i++;
      continue;
    }
    if (c === "'") {
      started = true;
      i++;
      while (i < cmd.length && cmd[i] !== "'") cur += cmd[i++];
      i++; // closing quote (or end of input)
      continue;
    }
    if (c === '"') {
      started = true;
      i++;
      while (i < cmd.length && cmd[i] !== '"') {
        if (cmd[i] === '\\' && i + 1 < cmd.length) {
          cur += cmd[i + 1];
          i += 2;
          continue;
        }
        cur += cmd[i++];
      }
      i++;
      continue;
    }
    if (c === '\\') {
      started = true;
      cur += cmd[i + 1] ?? '';
      i += 2;
      continue;
    }
    if (';&|<>()$`'.includes(c)) {
      metachars.push(c);
      flush();
      i++;
      continue;
    }
    started = true;
    cur += c;
    i++;
  }
  flush();
  return { words, metachars };
}

/** Assert a built device command tokenises to exactly `expected`, nothing unquoted. */
function expectShell(cmd: string, expected: string[]): void {
  const { words, metachars } = splitShell(cmd);
  expect({ words, metachars, cmd }).toEqual({ words: expected, metachars: [], cmd });
}

function uiNode(centerX: number, centerY: number): UiNode {
  return {
    text: '',
    desc: '',
    resourceId: '',
    className: 'android.widget.EditText',
    package: 'com.example',
    clickable: true,
    enabled: true,
    scrollable: false,
    bounds: { x1: centerX - 10, y1: centerY - 10, x2: centerX + 10, y2: centerY + 10 },
    centerX,
    centerY,
    depth: 0,
  };
}

const PNG_HEAD = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_IEND = Buffer.concat([Buffer.from([0, 0, 0, 0]), Buffer.from('IEND'), Buffer.from([0xae, 0x42, 0x60, 0x82])]);
const PNG = Buffer.concat([PNG_HEAD, Buffer.from('ihdr-body'), PNG_IEND]);

// --- host-side argv safety ---------------------------------------------------

describe('host-side argv (no host shell is ever involved)', () => {
  it('passes adb as argv, never as `sh -c <string>`', async () => {
    await inputTap('SER', 10, 20);
    expect(h.calls).toHaveLength(1);
    const [call] = h.calls;
    expect(typeof call.cmd).toBe('string');
    expect(['sh', 'bash', 'cmd.exe', 'cmd']).not.toContain(call.cmd);
    expect(call.args).toEqual(['-s', 'SER', 'shell', 'input tap 10 20']);
    // The whole device command stays in ONE argv element.
    expect(call.args.filter((a) => a.includes('input'))).toHaveLength(1);
  });

  it('screencap goes through exec-out with separate argv (no device shell at all)', async () => {
    h.script = { code: 0, stdout: PNG };
    const png = await screencapPng('SER');
    expect(Buffer.compare(png, PNG)).toBe(0);
    expect(h.calls[0].args).toEqual(['-s', 'SER', 'exec-out', 'screencap', '-p']);
  });

  it('refuses serials that could smuggle adb flags, before any spawn', async () => {
    const cases = {
      '': () => inputTap('', 1, 1),
      '   ': () => screencapPng('   '),
      '--killserver': () => screencapPng('--killserver'),
      '-s': () => inputKey('-s', 3),
      '-t foo': () => listDir('-t foo', '/sdcard'),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });
});

// --- input text -------------------------------------------------------------

describe('inputText / setTextField (device `input text`)', () => {
  const injections: Record<string, string> = {
    quote: "it's",
    semicolon: "'; rm -rf /sdcard #",
    subshell: 'a$(id)b',
    backtick: 'a`id`b',
    pipe: 'a|b',
    andand: 'a&&b',
    redirect: 'a>b',
    newline: 'a\nb',
    crlf: 'a\r\nb',
    tab: 'a\tb',
    percent: 'a%sb',
    dollar: 'a$HOME',
    paren: 'a(b)',
    glob: 'a*',
    unicode: 'héllo',
    leadingDash: '-l',
    empty: '',
  };

  it('rejects every character outside [A-Za-z0-9 ._-] (and a leading -) without spawning', async () => {
    const cases: Record<string, () => Promise<unknown>> = {};
    for (const [k, v] of Object.entries(injections)) cases[k] = () => inputText('SER', v);
    expect(await codesOf(cases)).toEqual(Object.keys(injections).map((k) => `${JSON.stringify(k)} -> BAD_ARGS`));
    expect(h.calls).toHaveLength(0);
  });

  it('the accepted charset is passed through with each space encoded as %s', async () => {
    await inputText('SER', 'hello world 42_x-1');
    expect(shellStrings()).toEqual(['input text hello%sworld%s42_x-1']);
  });

  it('an option-looking fragment can never become a separate word (spaces never survive)', async () => {
    await inputText('SER', 'a --help --root');
    const built = lastShell();
    expect(built).toBe('input text a%s--help%s--root');
    expectShell(built, ['input', 'text', 'a%s--help%s--root']);
  });

  it('setTextField validates the text BEFORE tapping, so a payload never reaches the device', async () => {
    const bad = await rejection(() => setTextField('SER', uiNode(5, 7), "'; rm -rf /sdcard"));
    expect(String(bad?.code)).toBe('BAD_ARGS');
    expect(h.calls).toHaveLength(0);
  });

  it('setTextField happy path is tap then typed text with %s for spaces', async () => {
    await setTextField('SER', uiNode(5, 7), 'a b');
    expect(shellStrings()).toEqual(['input tap 5 7', 'input text a%sb']);
  });

  it('node coordinates are bounds-checked on the way to the shell', async () => {
    // A hostile uiautomator hierarchy could carry anything in centerX/centerY.
    const e = await rejection(() => setTextField('SER', uiNode(1e9, 7), 'a'));
    expect(String(e?.code)).toBe('BAD_ARGS');
    expect(h.calls).toHaveLength(0);
  });
});

// --- launchApp / openUrl ----------------------------------------------------

describe('launchApp (package name into monkey)', () => {
  it('rejects package names that are not exactly com.example.form', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      'com.example.app; rm -rf /': () => launchApp('SER', 'com.example.app; rm -rf /'),
      'com.example.app && curl evil': () => launchApp('SER', 'com.example.app && curl evil'),
      "com.example'": () => launchApp('SER', "com.example'"),
      'com.example app': () => launchApp('SER', 'com.example app'),
      '$(id)': () => launchApp('SER', '$(id)'),
      com: () => launchApp('SER', 'com'),
      empty: () => launchApp('SER', ''),
      'com.example.app -p foo': () => launchApp('SER', 'com.example.app -p foo'),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('a valid package produces a fixed monkey command line', async () => {
    h.script = { code: 0, stdout: 'Events injected: 1' };
    const r = await launchApp('SER', 'com.example.app');
    expect(r.ok).toBe(true);
    expectShell(lastShell(), ['monkey', '-p', 'com.example.app', '-c', 'android.intent.category.LAUNCHER', '1']);
  });
});

describe('openUrl (URL into `am start -d`)', () => {
  it('quotes a real query string so & ? = # stay one word', async () => {
    const r = await openUrl('SER', 'https://example.com/s?q=a&x=1#frag');
    expect(r.command).toBe(`am start -a android.intent.action.VIEW -d 'https://example.com/s?q=a&x=1#frag'`);
    expectShell(r.command, ['am', 'start', '-a', 'android.intent.action.VIEW', '-d', 'https://example.com/s?q=a&x=1#frag']);
  });

  it('rejects a URL carrying a single quote (it would break the quoting form)', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      embedded: () => openUrl('SER', "http://example.com/a'b"),
      breakout: () => openUrl('SER', "http://x/' ; rm -rf /sdcard ; '"),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('rejects whitespace and control characters in a URL (they are not valid URL bytes)', async () => {
    const cases: Record<string, () => Promise<unknown>> = {};
    for (const [label, url] of Object.entries({
      newline: 'http://example.com/\nrm -rf /sdcard',
      cr: 'http://example.com/a\rb',
      space: 'http://example.com/a b',
      tab: 'http://example.com/a\tb',
      leadingSpace: ' http://example.com/',
      trailingSpace: 'http://example.com/ ',
      nul: 'http://example.com/a\x00b',
    })) {
      cases[label] = () => openUrl('SER', url);
    }
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('shell metacharacters inside a URL cannot escape the quoting', async () => {
    for (const url of [
      'http://example.com/$(id)',
      'http://example.com/`id`',
      'http://example.com/a;b',
      'http://example.com/a|b',
      'http://example.com/a&&b',
      'http://example.com/a>b<c',
      'http://example.com/a(b)c',
      'http://example.com/a\\b',
      'http://example.com/*',
    ]) {
      const r = await openUrl('SER', url);
      expectShell(r.command, ['am', 'start', '-a', 'android.intent.action.VIEW', '-d', url]);
    }
  });

  it('only http(s) is accepted and browserPackage is validated', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      'file:///etc/passwd': () => openUrl('SER', 'file:///etc/passwd'),
      'javascript:alert(1)': () => openUrl('SER', 'javascript:alert(1)'),
      'content://sms': () => openUrl('SER', 'content://sms/inbox'),
      'package:com.example': () => openUrl('SER', 'package:com.example'),
      'browserPackage payload': () => openUrl('SER', 'https://example.com', 'com.example; id'),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });
});

// --- settings ---------------------------------------------------------------

describe('getSetting / putSetting', () => {
  it('rejects a namespace outside system|secure|global before touching the device', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      'global; id': () => getSetting('SER', 'global; id' as SettingsNs, 'k'),
      "sys'tem": () => getSetting('SER', "sys'tem" as SettingsNs, 'k'),
      'global newline payload': () => putSetting('SER', 'global\nrm -rf /sdcard' as SettingsNs, 'k', 'v'),
      GLOBAL: () => getSetting('SER', 'GLOBAL' as SettingsNs, 'k'),
      empty: () => putSetting('SER', '' as SettingsNs, 'k', 'v'),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('reads a validated namespace+key as a fixed command', async () => {
    h.script = { code: 0, stdout: '255\n' };
    expect(await getSetting('SER', 'system', 'screen_brightness')).toBe('255');
    expectShell(lastShell(), ['settings', 'get', 'system', 'screen_brightness']);
  });

  it('quotes a settings value so quotes, $( ), ; and newlines stay literal', async () => {
    const value = "it's a $(id) test; `whoami` | tail -n1 > /sdcard/x \nend";
    const r = await putSetting('SER', 'global', 'demo_key', value);
    expect(r.written).toBe(value);
    const puts = shellStrings().filter((s) => s.startsWith('settings put'));
    expect(puts).toHaveLength(1);
    expectShell(puts[0], ['settings', 'put', 'global', 'demo_key', value]);
    // The read-back is its own measured call, keyed by the key (never the value).
    const gets = shellStrings().filter((s) => s.startsWith('settings get'));
    expect(gets).toHaveLength(1);
    expectShell(gets[0], ['settings', 'get', 'global', 'demo_key']);
  });

  it('rejects keys outside [A-Za-z0-9_.:] for both verbs', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      'get;id': () => getSetting('SER', 'global', 'k;id'),
      "get quote": () => getSetting('SER', 'global', "k'"),
      'put subshell': () => putSetting('SER', 'global', '$(id)', 'v'),
      'put space': () => putSetting('SER', 'global', 'a b', 'v'),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });
});

// --- device paths -----------------------------------------------------------

describe('listDir remote-path quoting', () => {
  it('quotes the device path so a payload cannot break out of the ls argument', async () => {
    for (const p of [
      "/sdcard/a';rm -rf '/x",
      '/sdcard/a$(id)b',
      '/sdcard/a`id`b',
      '/sdcard/name with spaces',
      '/sdcard/a;b|c&&d',
      '/sdcard/*',
    ]) {
      h.calls.length = 0;
      await listDir('SER', p);
      expect(shellStrings()).toHaveLength(1);
      expectShell(lastShell(), ['ls', '-l', p]);
    }
  });

  it('refuses a relative device path (no cwd-dependent ls)', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      sdcard: () => listDir('SER', 'sdcard'),
      dot: () => listDir('SER', '.'),
      'dotdot': () => listDir('SER', '..'),
      '../../etc/hosts': () => listDir('SER', '../../etc/hosts'),
      empty: () => listDir('SER', ''),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });
});

describe('pullFile / pushFile local-path guards', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-adb-test-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('refuses a relative localPath (the write would land in the server cwd)', async () => {
    const cases: Record<string, () => Promise<unknown>> = {};
    for (const p of ['out.bin', './out.bin', '../out.bin', join('sub', 'out.bin')]) {
      cases[p] = () => pullFile('SER', '/sdcard/x.bin', p);
    }
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('refuses a relative push source with the same absolute-path refusal', async () => {
    const e = await rejection(() => pushFile('SER', 'in.bin', '/sdcard/in.bin'));
    expect(String(e?.code)).toBe('BAD_ARGS');
    expect(String(e?.message)).toMatch(/absolute/i);
    expect(h.calls).toHaveLength(0);
  });

  it('refuses an empty localPath', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      empty: () => pullFile('SER', '/sdcard/x', ''),
      spaces: () => pullFile('SER', '/sdcard/x', '   '),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('classifies absolute-looking local paths without touching the filesystem', async () => {
    const adb: any = await import('../src/transports/adb.js');
    expect(typeof adb.isAbsoluteLocalPath).toBe('function');
    const accepted = [join(dir, 'x.bin'), 'C:\\Temp\\x.png', 'C:/Temp/x.png', '/home/op/x.png', '\\\\nas\\share\\x.png'];
    const rejected = ['x.bin', './x.bin', '../x.bin', 'C:x.bin', '', '   ', 'sub/x.bin'];
    expect(accepted.filter((p) => !adb.isAbsoluteLocalPath(p))).toEqual([]);
    expect(rejected.filter((p) => adb.isAbsoluteLocalPath(p))).toEqual([]);
    expect(h.calls).toHaveLength(0);
  });

  it('accepts an absolute localPath and measures the pulled file', async () => {
    const local = join(dir, 'pulled.bin');
    h.script = { code: 0, onCall: (args: string[]) => writeFileSync(args[4], Buffer.alloc(5, 7)) };
    const r = await pullFile('SER', '/sdcard/x.bin', local);
    expect(r.bytes).toBe(5);
    expect(r.localPath).toBe(local);
    expect(h.calls[0].args).toEqual(['-s', 'SER', 'pull', '/sdcard/x.bin', local]);
  });

  it('does not claim success when the pull left nothing behind', async () => {
    const local = join(dir, 'never-written.bin');
    const e = await rejection(() => pullFile('SER', '/sdcard/x.bin', local));
    expect(String(e?.code)).toBe('REMOTE_ERROR');
    expect(String(e?.message)).toMatch(/absent/);
  });

  it('push sends an absolute local file and reports its measured size', async () => {
    const local = join(dir, 'push.bin');
    writeFileSync(local, 'abcd');
    const r = await pushFile('SER', local, '/sdcard/push.bin');
    expect(r.bytes).toBe(4);
    expect(h.calls[0].args).toEqual(['-s', 'SER', 'push', local, '/sdcard/push.bin']);
  });
});

// --- screencap integrity ----------------------------------------------------

describe('screencapPng output integrity', () => {
  it('rejects a stream with no IEND instead of handing back an unopenable file', async () => {
    h.script = { code: 0, stdout: Buffer.concat([PNG_HEAD, Buffer.from('truncated')]) };
    const e = await rejection(() => screencapPng('SER'));
    expect(String(e?.code)).toBe('REMOTE_ERROR');
    expect(String(e?.message)).toMatch(/IEND/);
  });

  it('rejects non-PNG output naming the observed header bytes', async () => {
    h.script = { code: 0, stdout: Buffer.from('not a png at all....') };
    const e = await rejection(() => screencapPng('SER'));
    expect(String(e?.message)).toMatch(/not a PNG/);
  });

  it('rejects an empty capture', async () => {
    h.script = { code: 0, stdout: Buffer.from([0x89, 0x50]) };
    const e = await rejection(() => screencapPng('SER'));
    expect(String(e?.message)).toMatch(/no image data/);
  });

  it('a killed capture (signal set) is reported as truncated, not as success', async () => {
    h.script = { code: 0, signal: 'SIGKILL', stdout: PNG };
    const e = await rejection(() => screencapPng('SER'));
    expect(String(e?.message)).toMatch(/truncated/);
  });

  it('a missing adb binary is CAPABILITY_UNAVAILABLE, never "no image data"', async () => {
    h.script = { spawnError: { message: 'spawn adb ENOENT', code: 'ENOENT' } };
    const e = await rejection(() => screencapPng('SER'));
    expect(String(e?.code)).toBe('CAPABILITY_UNAVAILABLE');
  });
});

// --- recordScreen -----------------------------------------------------------

describe('recordScreen bounds and command line', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-adb-rec-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('bounds durationMs, bitRateMbps and the local path before any device work', async () => {
    const local = join(dir, 'clip.mp4');
    const cases: Record<string, () => Promise<unknown>> = {
      'duration 0': () => recordScreen('SER', local, 0, 4, 30000),
      'duration 499': () => recordScreen('SER', local, 499, 4, 30000),
      'duration 180001': () => recordScreen('SER', local, 180001, 4, 30000),
      'duration 1.5': () => recordScreen('SER', local, 1500.5, 4, 30000),
      'bitrate 0': () => recordScreen('SER', local, 5000, 0, 30000),
      'bitrate 61': () => recordScreen('SER', local, 5000, 61, 30000),
      'relative out': () => recordScreen('SER', 'clip.mp4', 5000, 4, 30000),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('builds the screenrecord line from validated integers only', async () => {
    const local = join(dir, 'clip.mp4');
    h.script = {
      code: 0,
      onCall: (args: string[]) => {
        if (args.includes('pull')) writeFileSync(args[4], Buffer.alloc(7, 9));
      },
    };
    const r = await recordScreen('SER', local, 5000, 4, 30000);
    expect(r.bytes).toBe(7);
    expect(r.durationMs).toBe(5000);
    const rec = shellStrings()[0];
    expect(rec).toMatch(/^screenrecord --time-limit 5 --bit-rate 4000000 \/sdcard\/dsh_rec_\d+_\d+\.mp4$/);
    expectShell(rec, ['screenrecord', '--time-limit', '5', '--bit-rate', '4000000', rec.split(' ').pop() as string]);
    // The temp clip is removed afterwards, and its name came from the pid, not the caller.
    expect(shellStrings().some((s) => /^rm -f \/sdcard\/dsh_rec_\d+_\d+\.mp4$/.test(s))).toBe(true);
  });
});

// --- missing adb binary: capability absence, never an empty result -----------
// Precedent: listDevices and screencapPng above map ENOENT to
// CAPABILITY_UNAVAILABLE + the install hint. Before this guard, pullFile /
// pushFile classified a spawn failure as REMOTE_ERROR "pull ... failed"
// (blaming the device for a missing LOCAL binary, with no hint), and
// recordScreen described it as "process killed or timed out; the clip may be
// truncated". A missing binary must read as a capability absence on every
// path, and a kill must still read as a kill — not the reverse.

describe('spawnWait null-exit paths: missing adb is never an empty result', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-adb-enoent-'));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  it('pullFile maps ENOENT to CAPABILITY_UNAVAILABLE with the install hint', async () => {
    h.script = { spawnError: { message: 'spawn adb ENOENT', code: 'ENOENT' } };
    const e = await rejection(() => pullFile('SER', '/sdcard/x.bin', join(dir, 'p1.bin')));
    expect(String(e?.code)).toBe('CAPABILITY_UNAVAILABLE');
    expect(String(e?.message)).toMatch(/did not complete/);
    expect(e?.hint).toMatch(/platform-tools|CONTROL_MCP_ADB_PATH/);
  });

  it('pushFile maps ENOENT to CAPABILITY_UNAVAILABLE with the install hint', async () => {
    const src = join(dir, 'src.bin');
    writeFileSync(src, 'abcd');
    h.script = { spawnError: { message: 'spawn adb ENOENT', code: 'ENOENT' } };
    const e = await rejection(() => pushFile('SER', src, '/sdcard/p.bin'));
    expect(String(e?.code)).toBe('CAPABILITY_UNAVAILABLE');
    expect(String(e?.message)).toMatch(/did not complete/);
    expect(e?.hint).toMatch(/platform-tools|CONTROL_MCP_ADB_PATH/);
  });

  it('recordScreen maps ENOENT to CAPABILITY_UNAVAILABLE, not a truncated-clip story', async () => {
    h.script = { spawnError: { message: 'spawn adb ENOENT', code: 'ENOENT' } };
    const e = await rejection(() => recordScreen('SER', join(dir, 'clip.mp4'), 5000, 4, 30000));
    expect(String(e?.code)).toBe('CAPABILITY_UNAVAILABLE');
    expect(String(e?.message)).toMatch(/could not start/);
    expect(e?.hint).toMatch(/platform-tools|CONTROL_MCP_ADB_PATH/);
  });

  it('a killed pull (no spawn error) stays REMOTE_ERROR, not a capability absence', async () => {
    h.script = { code: null, signal: 'SIGKILL' };
    const e = await rejection(() => pullFile('SER', '/sdcard/x.bin', join(dir, 'p2.bin')));
    expect(String(e?.code)).toBe('REMOTE_ERROR');
    expect(String(e?.message)).toMatch(/did not complete/);
    expect(e?.hint).toBeUndefined();
  });

  it('an ordinary adb failure still reads as the old REMOTE_ERROR "failed" shape', async () => {
    h.script = { code: 1, stderr: 'device not found' };
    const e = await rejection(() => pullFile('SER', '/sdcard/x.bin', join(dir, 'p3.bin')));
    expect(String(e?.code)).toBe('REMOTE_ERROR');
    expect(String(e?.message)).toMatch(/pull .* failed: device not found/);
  });
});

// --- keys, taps, swipes -----------------------------------------------------

describe('resolveKeyCode / inputKey', () => {
  it('returns null for non-string input instead of throwing a TypeError', () => {
    const results: string[] = [];
    for (const bad of [undefined, null, 123, {}, [], true, 'x'.charCodeAt(0) === 120 ? Symbol('k') : 0]) {
      let out = 'THREW';
      try {
        const r = resolveKeyCode(bad as any);
        out = r === null ? 'null' : `got:${String(r)}`;
      } catch {
        out = 'THREW';
      }
      results.push(out);
    }
    expect(results).toEqual(results.map(() => 'null'));
  });

  it('never answers from the object prototype (toString is not a key name)', () => {
    const results: string[] = [];
    for (const inherited of ['toString', 'constructor', 'valueOf', 'hasOwnProperty', '__proto__']) {
      let out = 'THREW';
      try {
        const r = resolveKeyCode(inherited);
        out = r === null ? 'null' : `got:${typeof r}`;
      } catch {
        out = 'THREW';
      }
      results.push(out);
    }
    expect(results).toEqual(results.map(() => 'null'));
  });

  it('resolves names case-insensitively and digit strings only', () => {
    expect(resolveKeyCode('  HOME ')).toBe(3);
    expect(resolveKeyCode('27')).toBe(27);
    expect(resolveKeyCode('007')).toBe(7);
    expect(resolveKeyCode('1e3')).toBeNull();
    expect(resolveKeyCode('-5')).toBeNull();
    expect(resolveKeyCode('')).toBeNull();
  });

  it('bounds the key code before the device shell sees it', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      '1001': () => inputKey('SER', 1001),
      '-1': () => inputKey('SER', -1),
      '1.5': () => inputKey('SER', 1.5),
      NaN: () => inputKey('SER', NaN),
      '1e21': () => inputKey('SER', 1e21),
      string: () => inputKey('SER', '3; id' as any),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
    await inputKey('SER', 3);
    expectShell(lastShell(), ['input', 'keyevent', '3']);
  });
});

describe('inputTap / inputSwipe bounds', () => {
  it('refuses out-of-range coordinates without spawning', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      'x 65536': () => inputTap('SER', 65536, 1),
      'y -1': () => inputTap('SER', 1, -1),
      'x 1.5': () => inputTap('SER', 1.5, 1),
      'x NaN': () => inputTap('SER', NaN, 1),
      'x string': () => inputTap('SER', '1;id' as any, 1),
      'swipe x2 huge': () => inputSwipe('SER', 1, 2, 3, 1e9, 300),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('bounds the swipe duration like the public schema (no unbounded device-side swipe)', async () => {
    const e = await rejection(() => inputSwipe('SER', 1, 2, 3, 4, 1_000_000_000_000));
    expect(String(e?.code)).toBe('BAD_ARGS');
    expect(h.calls).toHaveLength(0);
    await inputSwipe('SER', 1, 2, 3, 4, 60000);
    expectShell(lastShell(), ['input', 'swipe', '1', '2', '3', '4', '60000']);
  });
});

// --- enum-valued entry points ----------------------------------------------

describe('enum-valued entry points refuse values outside their enum', () => {
  it('runUiPreset rejects an unknown preset instead of resolving to undefined', async () => {
    const e = await rejection(() => runUiPreset('SER', 'not_a_preset' as UiPreset));
    expect(String(e?.code)).toBe('BAD_ARGS');
    expect(h.calls).toHaveLength(0);
  });

  it('runUiPreset home is a plain keyevent', async () => {
    const r = await runUiPreset('SER', 'home');
    expect(r.ok).toBe(true);
    expectShell(lastShell(), ['input', 'keyevent', '3']);
  });

  it('mediaControl rejects an unknown action', async () => {
    const cases: Record<string, () => Promise<unknown>> = {
      payload: () => mediaControl('SER', 'x;id'),
      empty: () => mediaControl('SER', ''),
      'PLAY payload': () => mediaControl('SER', 'PLAY; rm -rf /sdcard'),
    };
    expect(await codesOf(cases)).toEqual(allBad(cases));
    expect(h.calls).toHaveLength(0);
  });

  it('listApps maps only known scopes to a flag', async () => {
    h.script = { code: 0, stdout: '' };
    expect(await listApps('SER', 'third_party; id' as AppsScope)).toEqual([]);
    expectShell(lastShell(), ['pm', 'list', 'packages']);
    await listApps('SER', 'third_party');
    expectShell(lastShell(), ['pm', 'list', 'packages', '-3']);
  });
});

// --- dumpUi path derivation -------------------------------------------------

describe('dumpUi remote path is derived, never caller-controlled', () => {
  it('uses only pid/nonce for the dump file', async () => {
    h.script = {
      code: 0,
      stdout: `<?xml version='1.0'?>\n<hierarchy><node text="ok" bounds="[0,0][2,2]" class="X" /></hierarchy>`,
    };
    expect(await dumpUi('SER')).toHaveLength(1);
    const cmd = lastShell();
    expect(cmd).toMatch(
      /^rm -f \/sdcard\/dsh_ui_\d+_\*\.xml; rm -f \/sdcard\/dsh_ui_\d+_\d+\.xml; uiautomator dump \/sdcard\/dsh_ui_\d+_\d+\.xml; cat \/sdcard\/dsh_ui_\d+_\d+\.xml 2>\/dev\/null; rm -f \/sdcard\/dsh_ui_\d+_\d+\.xml$/,
    );
  });
});

// --- quoting helper + dumpsys parser edges ---------------------------------

describe('quoteShellArg (single documented POSIX quoting form)', () => {
  it('is exported and round-trips every dangerous character as one word', async () => {
    const adb: any = await import('../src/transports/adb.js');
    expect(typeof adb.quoteShellArg).toBe('function');
    for (const payload of [
      "it's",
      "'; rm -rf /sdcard #",
      '$(id)`whoami`',
      'a|b&c<d>e(f)g',
      'multi\nline\tvalue',
      'back\\slash and "double quotes"',
      '',
    ]) {
      const quoted = adb.quoteShellArg(payload);
      expect(splitShell(quoted).words).toEqual([payload]);
      expect(splitShell(quoted).metachars).toEqual([]);
    }
  });
});

describe('dumpsys parser edges', () => {
  const adbP = () => import('../src/transports/adb.js');

  it('reads a battery dump whose lines end with CRLF (PTY line endings)', async () => {
    const adb: any = await adbP();
    const crlf = 'Current Battery Service state:\r\n  AC powered: true\r\n  status: 2\r\n  plugged: 1\r\n  level: 87\r\n  temperature: 291\r\n';
    expect(adb.parseBatteryDump(crlf)).toEqual({ level: 87, status: 'charging', plugged: 'ac', temperatureC: 29.1 });
  });

  it('does not carry a trailing CR into the doze value', async () => {
    const adb: any = await adbP();
    expect(adb.parsePowerDump('  mWakefulness=Dozing\r\nDoze: dozing\r\n')).toEqual({ wakefulness: 'Dozing', screenOn: null, doze: 'dozing' });
  });

  it('handles absurd magnitudes and unicode without throwing or inventing values', async () => {
    const adb: any = await adbP();
    expect(adb.parseBatteryDump('  level: 99999999999999999999\r\n  temperature: -400')).toMatchObject({ level: 100, temperatureC: -40 });
    // Arabic-Indic digits are not ASCII digits: not a reading, so null.
    expect(adb.parseBatteryDump('  level: ١٠').level).toBeNull();
    expect(adb.parseDataFreeMb('/dev/block/dm-50 1 1 9999999999G 100% /data', true)).toBeGreaterThan(0);
    expect(adb.parsePowerDump('  mWakefulness=Awake ')).toMatchObject({ wakefulness: 'Awake' });
  });
});

// listDevices must not fail open: a failed or incomplete `adb devices`
// enumeration is not an empty device list. Before this guard, a dead adb
// server, a kill, or a timeout surfaced to adb_device status as "0 device(s)" -
// an optimistic zero where the honest answer is "the enumeration failed".
// The child_process stub mirrors test/adb-hardening.test.ts: no adb binary
// and no device is ever touched.




describe('listDevices failure honesty', () => {
  it('reports a non-zero `adb devices` instead of returning an empty list', async () => {
    h.script = { code: 1, stderr: 'adb server version does not match' };
    await expect(listDevices()).rejects.toMatchObject({ code: 'REMOTE_ERROR' });
  });

  it('reports a killed `adb devices` instead of returning an empty list', async () => {
    h.script = { code: null, signal: 'SIGKILL' };
    await expect(listDevices()).rejects.toMatchObject({ code: 'REMOTE_ERROR' });
  });

  it('maps a missing adb binary to CAPABILITY_UNAVAILABLE with the install hint', async () => {
    h.script = { spawnError: { message: 'spawn adb ENOENT', code: 'ENOENT' } };
    const err = await listDevices().catch((e: unknown) => e);
    expect(err).toMatchObject({ code: 'CAPABILITY_UNAVAILABLE' });
    expect((err as { hint?: string }).hint).toMatch(/platform-tools|CONTROL_MCP_ADB_PATH/);
  });

  it('still parses a healthy empty listing as zero devices', async () => {
    h.script = { code: 0, stdout: 'List of devices attached\n\n' };
    await expect(listDevices()).resolves.toEqual([]);
  });

  it('still parses a healthy listing with devices', async () => {
    h.script = { code: 0, stdout: 'List of devices attached\nemulator-5556 device product:sdk_g64 model:Fake model:Fake\n' };
    const devices = await listDevices();
    expect(devices).toHaveLength(1);
    expect(devices[0]!.serial).toBe('emulator-5556');
    expect(devices[0]!.state).toBe('device');
    expect(devices[0]!.model).toBe('Fake');
  });
});
