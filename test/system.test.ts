// system.test.ts — the three system-introspection suites merged into one file
// so the fast tier loads the metrics/capability graphs once. Domains: sysinfo
// (PowerShell metrics command builders + parsers), capability (RDP probe
// classification + interface pick), privilege-classify (Windows integrity /
// privilege probing). Verbatim bodies, one describe per source file.
import { describe, it, expect } from 'vitest';
import { buildMetricsCommand, parseLinuxMetrics, parseWindowsMetrics } from '../src/transports/sysinfo.js';
import { classifyRdp, pickInterface } from '../src/capability.js';
import type { InterfacePick, RdpProbeInput, RdpUnreason } from '../src/capability.js';
import { isPrivileged, windowsIntegrityLabel } from '../src/tools/registry.js';

describe('sysinfo metrics (from sysinfo.test.ts)', () => {
// Pure tests only: fixtures in, values out. No ssh, no network, no fs.
//
// Every expected number below is hand-computed from the fixture and shown in a
// comment — the point is that the arithmetic in the parser is pinned by literal
// expectations, not by re-running the same expression through the code.

// decode a psCommand() wrapper back to the PowerShell it will run
const decodePs = (cmd: string): string => Buffer.from(cmd.split(' ')[4], 'base64').toString('utf16le');

// A realistic Linux snapshot: a login banner BEFORE the first marker (must be
// dropped, never mistaken for the hostname), and one df row at 100%.
const LINUX_STDOUT = [
  'Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)',
  '',
  '===HOSTNAME===',
  'web-01',
  '===UPTIME===',
  '892134.56 1623411.02',
  '===LOAD===',
  '0.12 0.08 0.03 1/123 4567',
  '===CPU===',
  '8',
  '===MEM===',
  'MemTotal:       16316428 kB',
  'MemFree:          534212 kB',
  'MemAvailable:    8214520 kB',
  'Buffers:          231004 kB',
  'Cached:          6102332 kB',
  'SwapTotal:       4194300 kB',
  'SwapFree:        3145728 kB',
  '===DISK===',
  'Filesystem     1024-blocks    Used Available Capacity Mounted on',
  '/dev/sda1         49170820 31200100  15456200  67% /',
  '/dev/sdb1        961302528 614592448 298698240  68% /data',
  '/dev/loop0           51200     51200         0 100% /snap/core/1',
  '===PS===',
  'nginx              1234 12.5  1.3',
  'kworker/0:1-events    0  0.0  0.0',
  'postgres            987  8.1  0.4',
  'java               4321  3.2  0.9',
  '',
].join('\n');

describe('parseLinuxMetrics — full snapshot', () => {
  const m = parseLinuxMetrics(LINUX_STDOUT);

  it('parses identity, uptime, load and cpu count', () => {
    // the pre-marker banner is dropped, not treated as the hostname
    expect(m.os).toBe('linux');
    expect(m.hostname).toBe('web-01');
    expect(m.uptimeSec).toBe(892134.56); // first float of /proc/uptime
    expect(m.loadAvg).toEqual([0.12, 0.08, 0.03]); // first three floats, "1/123" untouched
    expect(m.cpuCount).toBe(8);
    expect(m.collectedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it('converts /proc/meminfo kB to decimal MB without guessing', () => {
    // MemTotal 16316428 kB / 1024 = 15934.01171875 -> 15934
    expect(m.memTotalMb).toBe(15934);
    // (16316428 - 8214520) = 8101908 kB / 1024 = 7912.01953125 -> 7912
    expect(m.memUsedMb).toBe(7912);
    // SwapTotal 4194300 / 1024 = 4095.99609375 -> 4096
    expect(m.swapTotalMb).toBe(4096);
    // (4194300 - 3145728) = 1048572 / 1024 = 1023.99609375 -> 1024
    expect(m.swapUsedMb).toBe(1024);
  });

  it('parses df -P rows (1024-blocks -> decimal MB) including a 100% row', () => {
    expect(m.disks).toHaveLength(3); // header row skipped
    expect(m.disks[0]).toEqual({
      mount: '/',
      filesystem: '/dev/sda1',
      // 49170820 blocks * 1024 = 50350919680 B / 1e6 = 50350.91968 -> 50351
      totalMb: 50351,
      // 31200100 * 1024 = 31948902400 / 1e6 = 31948.9024 -> 31949
      usedMb: 31949,
      // 15456200 * 1024 = 15827148800 / 1e6 = 15827.1488 -> 15827
      freeMb: 15827,
      usedPct: 67,
    });
    expect(m.disks[1]).toMatchObject({ mount: '/data', filesystem: '/dev/sdb1', totalMb: 984374, usedMb: 629343, freeMb: 305867, usedPct: 68 });
    // the full disk: 51200 blocks * 1024 = 52428800 / 1e6 = 52.4288 -> 52
    expect(m.disks[2]).toEqual({ mount: '/snap/core/1', filesystem: '/dev/loop0', totalMb: 52, usedMb: 52, freeMb: 0, usedPct: 100 });
  });

  it('derives process memMb from %mem of the measured MemTotal', () => {
    expect(m.topProcesses).toHaveLength(4);
    // 12.5% of 15934 MB = 1991.75 -> 1992
    expect(m.topProcesses[0]).toEqual({ name: 'nginx', pid: 1234, memMb: 1992, cpuPct: 1.3 });
    // comm containing no spaces, pid 0, 0.0% -> 0 MB (a measurement, not a null)
    expect(m.topProcesses[1]).toEqual({ name: 'kworker/0:1-events', pid: 0, memMb: 0, cpuPct: 0 });
    // 8.1% of 15934 = 1290.654 -> 1291
    expect(m.topProcesses[2]).toEqual({ name: 'postgres', pid: 987, memMb: 1291, cpuPct: 0.4 });
    // 3.2% of 15934 = 509.888 -> 510
    expect(m.topProcesses[3]).toEqual({ name: 'java', pid: 4321, memMb: 510, cpuPct: 0.9 });
  });

  it('is silent when nothing is missing — a clean snapshot has no warnings', () => {
    expect(m.warnings).toEqual([]);
  });
});

describe('parseLinuxMetrics — honesty regressions', () => {
  it('reports memUsedMb as null (never a guess) when MemAvailable is absent', () => {
    const oldKernel = LINUX_STDOUT.replace('MemAvailable:    8214520 kB\n', '');
    expect(oldKernel).not.toContain('MemAvailable');
    const m = parseLinuxMetrics(oldKernel);
    expect(m.memTotalMb).toBe(15934); // still measured
    expect(m.memUsedMb).toBeNull(); // NOT reconstructed from MemFree+Buffers+Cached
    expect(m.warnings.some((x) => x.includes('MemAvailable') && x.includes('memUsedMb'))).toBe(true);
    // and the process column that depends on MemTotal is still fine
    expect(m.topProcesses[0].memMb).toBe(1992);
  });

  it('warns instead of inventing when the DISK section is empty', () => {
    const noDf = LINUX_STDOUT.replace(/===DISK===\n[\s\S]*?(?====PS===)/, '===DISK===\n');
    const m = parseLinuxMetrics(noDf);
    expect(m.disks).toEqual([]);
    expect(m.warnings.some((x) => x.includes('df produced no rows'))).toBe(true);
    // the rest of the snapshot is still real
    expect(m.memTotalMb).toBe(15934);
    expect(m.warnings).toHaveLength(1);
  });

  it('warns instead of inventing when df emitted only its header', () => {
    const headerOnly = LINUX_STDOUT.replace(/===DISK===\n[\s\S]*?(?====PS===)/, '===DISK===\nFilesystem     1024-blocks    Used Available Capacity Mounted on\n');
    const m = parseLinuxMetrics(headerOnly);
    expect(m.disks).toEqual([]);
    expect(m.warnings.some((x) => x.includes('df produced no rows'))).toBe(true);
  });

  it('keeps loadAvg null on a malformed load line — no [0,0,0] default', () => {
    const bad = LINUX_STDOUT.replace('0.12 0.08 0.03 1/123 4567', 'load average: n/a');
    expect(parseLinuxMetrics(bad).loadAvg).toBeNull();
    const partial = LINUX_STDOUT.replace('0.12 0.08 0.03 1/123 4567', '0.12 0.08');
    expect(parseLinuxMetrics(partial).loadAvg).toBeNull();
    const warns = parseLinuxMetrics(bad).warnings;
    expect(warns.some((x) => x.includes('loadAvg'))).toBe(true);
  });

  it('reports a missing section as absent, not as zero', () => {
    const noCpu = LINUX_STDOUT.replace('===CPU===\n8\n', '');
    const m = parseLinuxMetrics(noCpu);
    expect(m.cpuCount).toBeNull();
    expect(m.warnings.some((x) => x.includes('CPU section absent') && x.includes('cpuCount'))).toBe(true);
  });

  it('parses nothing and says so for output with no markers', () => {
    const m = parseLinuxMetrics('');
    expect(m.hostname).toBeNull();
    expect(m.uptimeSec).toBeNull();
    expect(m.loadAvg).toBeNull();
    expect(m.cpuCount).toBeNull();
    expect(m.memTotalMb).toBeNull();
    expect(m.disks).toEqual([]);
    expect(m.topProcesses).toEqual([]);
    expect(m.warnings[0]).toContain('no ===NAME=== markers');
  });

  it('warns when ps is unsupported instead of returning an empty success', () => {
    const noPs = LINUX_STDOUT.replace(/===PS===\n[\s\S]*$/, '===PS===\n');
    const m = parseLinuxMetrics(noPs);
    expect(m.topProcesses).toEqual([]);
    expect(m.warnings.some((x) => x.includes('ps produced no rows'))).toBe(true);
  });

  it('keeps process memMb null when MemTotal is unknown rather than assuming a size', () => {
    const noMemTotal = LINUX_STDOUT.replace('MemTotal:       16316428 kB\n', '');
    const m = parseLinuxMetrics(noMemTotal);
    expect(m.memTotalMb).toBeNull();
    expect(m.topProcesses[0].memMb).toBeNull();
    expect(m.topProcesses[0].name).toBe('nginx'); // the name/pid reading does not depend on memory
    expect(m.warnings.some((x) => x.includes('MemTotal'))).toBe(true);
  });

  it('parses a df filesystem name containing a space by reading from the right', () => {
    // df -P escapes spaces in the MOUNT column, so only the device column can
    // hold raw spaces; reading the last five fields keeps the split correct.
    const odd = LINUX_STDOUT.replace(
      '/dev/sda1         49170820 31200100  15456200  67% /',
      'my volume name      49170820 31200100  15456200  67% /mnt/x',
    );
    const m = parseLinuxMetrics(odd);
    expect(m.disks[0].mount).toBe('/mnt/x');
    expect(m.disks[0].filesystem).toBe('my volume name');
    expect(m.disks[0].totalMb).toBe(50351);
    expect(m.disks[0].usedPct).toBe(67);
    expect(m.warnings).toEqual([]);
  });
});

describe('parseLinuxMetrics — malformed rows, ps headers and counter sanity', () => {
  it('skips a ps header row instead of inventing a COMMAND process', () => {
    // Some ps builds ignore the `comm=` header suppression; the header would
    // otherwise enter topProcesses as a bogus process with all-null fields.
    const withHeader = LINUX_STDOUT.replace('===PS===\n', '===PS===\nCOMMAND   PID %MEM %CPU\n');
    const m = parseLinuxMetrics(withHeader);
    expect(m.topProcesses).toHaveLength(4);
    expect(m.topProcesses.some((p) => p.name === 'COMMAND')).toBe(false);
    expect(m.topProcesses[0]).toEqual({ name: 'nginx', pid: 1234, memMb: 1992, cpuPct: 1.3 });
  });

  it('keeps a real process named COMMAND (a numeric pid position is not a header)', () => {
    // Over-refusal guard: the header skip must not eat real rows.
    const renamed = LINUX_STDOUT.replace('nginx              1234 12.5  1.3', 'COMMAND            1234 12.5  1.3');
    const m = parseLinuxMetrics(renamed);
    expect(m.topProcesses[0]).toEqual({ name: 'COMMAND', pid: 1234, memMb: 1992, cpuPct: 1.3 });
    expect(m.warnings).toEqual([]);
  });

  it('warns and skips a df row with fewer than 6 fields', () => {
    const short = LINUX_STDOUT.replace('/dev/loop0           51200     51200         0 100% /snap/core/1', '/dev/sdz 12345');
    const m = parseLinuxMetrics(short);
    expect(m.disks).toHaveLength(2);
    expect(m.warnings.some((x) => x.includes('df row skipped'))).toBe(true);
  });

  it('nulls usedPct and warns when a df row has no parsable Capacity%', () => {
    const noPct = LINUX_STDOUT.replace('/dev/sda1         49170820 31200100  15456200  67% /', '/dev/sda1         49170820 31200100  15456200     - /');
    const m = parseLinuxMetrics(noPct);
    expect(m.disks[0].usedPct).toBeNull();
    expect(m.disks[0].totalMb).toBe(50351); // the sizes are still a measurement
    expect(m.warnings.some((x) => x.includes('Capacity'))).toBe(true);
  });

  it('nulls memUsedMb instead of a negative when MemAvailable exceeds MemTotal', () => {
    // Seen with cgroup/containers: the counters disagree. A negative "used" is
    // not a measurement, and clamping to 0 would be a guess.
    const bogus = LINUX_STDOUT.replace('MemAvailable:    8214520 kB', 'MemAvailable:    99999999 kB');
    const m = parseLinuxMetrics(bogus);
    expect(m.memTotalMb).toBe(15934);
    expect(m.memUsedMb).toBeNull();
    expect(m.warnings.some((x) => x.includes('MemAvailable exceeds MemTotal'))).toBe(true);
  });

  it('nulls swapUsedMb instead of a negative when SwapFree exceeds SwapTotal', () => {
    const bogus = LINUX_STDOUT.replace('SwapFree:        3145728 kB', 'SwapFree:        99999999 kB');
    const m = parseLinuxMetrics(bogus);
    expect(m.swapTotalMb).toBe(4096);
    expect(m.swapUsedMb).toBeNull();
    expect(m.warnings.some((x) => x.includes('SwapFree exceeds SwapTotal'))).toBe(true);
  });

  it('reports an empty uptime body as unparsable, not as 0', () => {
    const noUp = LINUX_STDOUT.replace('892134.56 1623411.02\n', '');
    const m = parseLinuxMetrics(noUp);
    expect(m.uptimeSec).toBeNull();
    expect(m.warnings.some((x) => x.includes('uptimeSec'))).toBe(true);
  });
});

// What the registry gets after extractJson() on ConvertTo-Json output.
// CpuCount is a STRING because it comes from $env:NUMBER_OF_PROCESSORS.
const WINDOWS_JSON = {
  ComputerName: 'WS-DEPLOY-01',
  CpuCount: '12',
  OS: {
    LastBootUpTime: '2026-11-20T06:20:00.000Z',
    TotalVisibleMemorySize: 33423020, // kB
    FreePhysicalMemory: 8123456, // kB
    TotalVirtualMemorySize: 40894444, // kB
    FreeVirtualMemory: 12345678, // kB
  },
  Disks: [
    { DeviceID: 'C:', Size: 511101104128, FreeSpace: 193273528320 }, // bytes
    { DeviceID: 'D:', Size: 1000000000000, FreeSpace: 1000000000000 },
  ],
  Top: [
    { Name: 'chrome', Id: 8812, WS: 1234567890 },
    { Name: 'Code', Id: 4004, WS: 850000000 },
  ],
  Now: '2026-11-23T10:37:05.000Z',
};

describe('parseWindowsMetrics — full snapshot', () => {
  const m = parseWindowsMetrics(WINDOWS_JSON, '2026-11-23T10:37:07.000Z');

  it('maps identity and cpu count, and keeps loadAvg null', () => {
    expect(m.os).toBe('windows');
    expect(m.hostname).toBe('WS-DEPLOY-01');
    expect(m.cpuCount).toBe(12); // '12' from the environment, coerced
    // Windows has no Unix load average: null, not zeros.
    expect(m.loadAvg).toBeNull();
    expect(m.collectedAt).toBe('2026-11-23T10:37:07.000Z');
  });

  it('converts the kB memory properties to decimal MB', () => {
    // 33423020 / 1024 = 32639.66796875 -> 32640
    expect(m.memTotalMb).toBe(32640);
    // (33423020 - 8123456) = 25299564 / 1024 = 24706.60546875 -> 24707
    expect(m.memUsedMb).toBe(24707);
    // 40894444 / 1024 = 39935.98046875 -> 39936
    expect(m.swapTotalMb).toBe(39936);
    // (40894444 - 12345678) = 28548766 / 1024 = 27879.654296875 -> 27880
    expect(m.swapUsedMb).toBe(27880);
  });

  it('computes uptimeSec from Now - LastBootUpTime', () => {
    // 2026-11-23T10:37:05Z - 2026-11-20T06:20:00Z = 3d 4h 17m 5s
    // = 259200 + 14400 + 1020 + 5 = 274625 s
    expect(m.uptimeSec).toBe(274625);
  });

  it('converts disk BYTES to decimal MB and computes used%', () => {
    expect(m.disks).toHaveLength(2);
    expect(m.disks[0]).toEqual({
      mount: 'C:',
      filesystem: null,
      // 511101104128 / 1e6 = 511101.104128 -> 511101
      totalMb: 511101,
      // (511101104128 - 193273528320) = 317827575808 / 1e6 = 317827.575808 -> 317828
      usedMb: 317828,
      // 193273528320 / 1e6 = 193273.52832 -> 193274
      freeMb: 193274,
      // 317827575808 / 511101104128 * 100 = 62.184... -> 62
      usedPct: 62,
    });
    // an empty volume is a measurement, not a missing value
    expect(m.disks[1]).toEqual({ mount: 'D:', filesystem: null, totalMb: 1000000, usedMb: 0, freeMb: 1000000, usedPct: 0 });
  });

  it('reports process working set in MB and per-process cpuPct as null', () => {
    expect(m.topProcesses).toHaveLength(2);
    // 1234567890 B / 1e6 = 1234.56789 -> 1235
    expect(m.topProcesses[0]).toEqual({ name: 'chrome', pid: 8812, memMb: 1235, cpuPct: null });
    expect(m.topProcesses[1]).toEqual({ name: 'Code', pid: 4004, memMb: 850, cpuPct: null });
    expect(m.topProcesses.every((p) => p.cpuPct === null)).toBe(true);
  });

  it('produces no warnings for a complete payload', () => {
    expect(m.warnings).toEqual([]);
  });
});

describe('parseWindowsMetrics — honesty regressions', () => {
  it('says so when there is no payload at all', () => {
    for (const bad of [null, undefined, 'not json', 42, [1, 2]]) {
      const m = parseWindowsMetrics(bad);
      expect(m.warnings.length).toBeGreaterThan(0);
      expect(m.warnings).toContain('no parseable metrics payload');
      expect(m.hostname).toBeNull();
      expect(m.uptimeSec).toBeNull();
      expect(m.loadAvg).toBeNull();
      expect(m.cpuCount).toBeNull();
      expect(m.memTotalMb).toBeNull();
      expect(m.memUsedMb).toBeNull();
      expect(m.swapTotalMb).toBeNull();
      expect(m.swapUsedMb).toBeNull();
      expect(m.disks).toEqual([]);
      expect(m.topProcesses).toEqual([]);
    }
  });

  it('does not invent memory when the OS object is missing', () => {
    const m = parseWindowsMetrics({ ComputerName: 'BOX', CpuCount: '4' });
    expect(m.hostname).toBe('BOX');
    expect(m.cpuCount).toBe(4);
    expect(m.memTotalMb).toBeNull();
    expect(m.memUsedMb).toBeNull();
    expect(m.uptimeSec).toBeNull();
    expect(m.warnings.some((x) => x.includes('OS payload'))).toBe(true);
  });

  it('survives the PS 5.1 -Depth truncation shape (OS serialized as a string)', () => {
    // ConvertTo-Json -Depth 2 writes the nested CimInstance as its ToString().
    const m = parseWindowsMetrics({ ComputerName: 'BOX', OS: 'Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_OperatingSystem' });
    expect(m.memTotalMb).toBeNull();
    expect(m.uptimeSec).toBeNull();
    expect(m.warnings.some((x) => x.includes('OS payload'))).toBe(true);
  });

  it('nulls memory rather than assuming a boot when a date is unparsable', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Now: 'tomorrow-ish' });
    expect(m.uptimeSec).toBeNull();
    expect(m.memTotalMb).toBe(32640); // the other OS fields are still real
    expect(m.warnings.some((x) => x.includes('uptimeSec'))).toBe(true);
  });

  it('refuses a negative uptime from clock skew', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Now: '2026-11-19T06:20:00.000Z' });
    expect(m.uptimeSec).toBeNull();
    expect(m.warnings.some((x) => x.includes('clock skew'))).toBe(true);
  });

  it('reads the PowerShell 5.1 "/Date(ms+offset)/" form', () => {
    // The number is UTC ms; the ±HHmm suffix is display-only, so a differing
    // suffix on the two values must not shift the difference.
    const m = parseWindowsMetrics({
      ComputerName: 'BOX',
      OS: { ...WINDOWS_JSON.OS, LastBootUpTime: '/Date(1000000000000+0000)/' },
      Now: '/Date(1000274625000-0500)/',
    });
    expect(m.uptimeSec).toBe(274625);
  });

  it('nulls the fields of a disk row with no Size instead of dividing by zero', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: [{ DeviceID: 'E:', Size: 0, FreeSpace: 0 }] });
    expect(m.disks).toHaveLength(1);
    expect(m.disks[0]).toEqual({ mount: 'E:', filesystem: null, totalMb: 0, usedMb: 0, freeMb: 0, usedPct: null });
    const noSize = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: [{ DeviceID: 'E:' }] });
    expect(noSize.disks[0]).toEqual({ mount: 'E:', filesystem: null, totalMb: null, usedMb: null, freeMb: null, usedPct: null });
    expect(noSize.warnings.some((x) => x.includes('E:') && x.includes('Size absent'))).toBe(true);
  });

  it('warns when a whole section returned nothing', () => {
    const m = parseWindowsMetrics({ ComputerName: 'BOX', CpuCount: '2', OS: WINDOWS_JSON.OS, Now: WINDOWS_JSON.Now });
    expect(m.disks).toEqual([]);
    expect(m.topProcesses).toEqual([]);
    expect(m.warnings.some((x) => x.includes('no disk rows'))).toBe(true);
    expect(m.warnings.some((x) => x.includes('no process rows'))).toBe(true);
    expect(m.uptimeSec).toBe(274625);
  });
});

// ---- PS 5.1 ConvertTo-Json date serialization (live-measured) ---------------
// With `ConvertTo-Json -Compress -Depth 6`, Windows PowerShell 5.1 writes a
// [DateTime] property in one of two shapes depending on where it came from:
// the Microsoft-JSON string "\/Date(ms)\/", or an OBJECT. Live output on host
// n100 (the reported failure — BOTH dates are objects):
//   Now            = {"value":"\/Date(1795434601250)\/","DateTime":"Monday, November 23, 2026 11:50:01 AM"}
//   LastBootUpTime = {"value":"\/Date(1795346693413)\/","DateTime":"Sunday, November 22, 2026 6:24:53 AM"}
// Live output on host X1 (PS 5.1.26100 — CIM date a bare string, (Get-Date) an
// object with an extra DisplayHint member):
//   LastBootUpTime = "\/Date(1795362141500)\/"
//   Now            = {"value":"\/Date(1795435307167)\/","DisplayHint":2,"DateTime":"Monday, November 23, 2026 7:01:47 AM"}
// `\/` is the JSON escape for `/`, so after JSON.parse the string is
// /Date(ms)/. The ms figure is already UTC; ±hhmm suffixes are display-only.
describe('parseWindowsMetrics — PS 5.1 ConvertTo-Json date serialization', () => {
  const withDates = (boot: unknown, now: unknown): unknown => ({
    ...WINDOWS_JSON,
    OS: { ...WINDOWS_JSON.OS, LastBootUpTime: boot },
    Now: now,
  });

  it('parses the n100 payload where both dates are {"value":"/Date(ms)/"} objects', () => {
    // 1795434601250 − 1795346693413 = 87907837 ms = 87907.837 s — the n100
    // uptime the live host reported as "not measured".
    const m = parseWindowsMetrics(
      withDates(
        { value: '/Date(1795346693413)/', DateTime: 'Sunday, November 22, 2026 6:24:53 AM' },
        { value: '/Date(1795434601250)/', DateTime: 'Monday, November 23, 2026 11:50:01 AM' },
      ),
    );
    expect(m.uptimeSec).toBe(87907.837);
    expect(m.warnings).toEqual([]);
  });

  it('parses the live X1 mix: CIM date as a bare string, (Get-Date) as an object', () => {
    // 1795435307167 − 1795362141500 = 73165667 ms = 73165.667 s
    const m = parseWindowsMetrics(
      withDates('/Date(1795362141500)/', { value: '/Date(1795435307167)/', DisplayHint: 2, DateTime: 'Monday, November 23, 2026 7:01:47 AM' }),
    );
    expect(m.uptimeSec).toBe(73165.667);
    expect(m.warnings).toEqual([]);
  });

  it('reads /Date(ms+hhmm)/ inside the object and ignores the display offset', () => {
    const m = parseWindowsMetrics(withDates({ value: '/Date(1000000000000+0000)/' }, { value: '/Date(1000274625000-0500)/' }));
    expect(m.uptimeSec).toBe(274625);
  });

  it('accepts an ISO string or a bare epoch-ms number wherever a date appears', () => {
    const iso = parseWindowsMetrics(withDates({ value: '2026-11-20T06:20:00.000Z' }, { value: '2026-11-23T10:37:05.000Z' }));
    expect(iso.uptimeSec).toBe(274625);
    const nums = parseWindowsMetrics(withDates(1000000000000, 1000274625000));
    expect(nums.uptimeSec).toBe(274625);
    expect(nums.warnings).toEqual([]);
  });

  it('never parses the locale display string — only the zone-bearing value', () => {
    // {"DateTime":"Monday, November 23, 2026 11:50:01 AM"} carries no timezone
    // and its interpretation is locale-dependent; using it could shift uptime
    // by hours. An object without a usable .value stays unmeasured.
    const m = parseWindowsMetrics(
      withDates(
        { DateTime: 'Sunday, November 22, 2026 6:24:53 AM' },
        { value: 'soon', DateTime: 'Monday, November 23, 2026 11:50:01 AM' },
      ),
    );
    expect(m.uptimeSec).toBeNull();
    expect(m.warnings.some((x) => x.includes('LastBootUpTime and/or Now unparsable'))).toBe(true);
    expect(m.memTotalMb).toBe(32640); // the rest of the OS payload is still real
  });

  it('still refuses a negative uptime when both dates arrive in object form', () => {
    const m = parseWindowsMetrics(withDates({ value: '/Date(1000274625000)/' }, { value: '/Date(1000000000)/' }));
    expect(m.uptimeSec).toBeNull();
    expect(m.warnings.some((x) => x.includes('clock skew'))).toBe(true);
  });
});

describe('parseWindowsMetrics — one-row payloads (object or array)', () => {
  it('parses a single disk delivered as a bare object, not only as an array', () => {
    // A one-row result can arrive as {...} rather than [...] (any producer that
    // collapses a single-element collection). That is real measured data and
    // must not be reported as "Win32_LogicalDisk returned nothing".
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: { DeviceID: 'C:', Size: 511101104128, FreeSpace: 193273528320 } });
    expect(m.disks).toHaveLength(1);
    expect(m.disks[0]).toEqual({ mount: 'C:', filesystem: null, totalMb: 511101, usedMb: 317828, freeMb: 193274, usedPct: 62 });
    expect(m.warnings).toEqual([]);
  });

  it('parses a single process delivered as a bare object', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Top: { Name: 'chrome', Id: 8812, WS: 1234567890 } });
    expect(m.topProcesses).toHaveLength(1);
    expect(m.topProcesses[0]).toEqual({ name: 'chrome', pid: 8812, memMb: 1235, cpuPct: null });
    expect(m.warnings).toEqual([]);
  });

  it('warns when a section arrives as an empty array instead of staying silent', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: [], Top: [] });
    expect(m.disks).toEqual([]);
    expect(m.topProcesses).toEqual([]);
    expect(m.warnings).toContain('no disk rows (Win32_LogicalDisk returned nothing)');
    expect(m.warnings).toContain('no process rows (Get-Process returned nothing)');
  });

  it('does not arrayify a whole-section string (depth truncation) into a bogus row', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: 'System.Object[]', Top: 'System.Object[]' });
    expect(m.disks).toEqual([]);
    expect(m.topProcesses).toEqual([]);
    expect(m.warnings).toContain('no disk rows (Win32_LogicalDisk returned nothing)');
    expect(m.warnings).toContain('no process rows (Get-Process returned nothing)');
  });

  it('skips a depth-truncated non-object row inside an array with a warning', () => {
    const m = parseWindowsMetrics({
      ...WINDOWS_JSON,
      Disks: [{ DeviceID: 'C:', Size: 1000000000, FreeSpace: 500000000 }, 'Microsoft.Management.Infrastructure.CimInstance#root/cimv2/Win32_LogicalDisk'],
    });
    expect(m.disks).toHaveLength(1);
    expect(m.warnings).toContain('disk row is not an object, skipped');
  });
});

describe('parseWindowsMetrics — counter sanity (never an impossible number)', () => {
  it('nulls used/usedPct when FreeSpace exceeds Size instead of a negative', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: [{ DeviceID: 'C:', Size: 1000000000, FreeSpace: 2000000000 }] });
    expect(m.disks[0]).toEqual({ mount: 'C:', filesystem: null, totalMb: 1000, usedMb: null, freeMb: 2000, usedPct: null });
    expect(m.warnings.some((x) => x.includes('C:') && x.includes('inconsistent'))).toBe(true);
  });

  it('nulls disk sizes instead of negatives when a CIM counter is negative', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, Disks: [{ DeviceID: 'E:', Size: -1, FreeSpace: 500000000 }] });
    expect(m.disks[0]).toEqual({ mount: 'E:', filesystem: null, totalMb: null, usedMb: null, freeMb: 500, usedPct: null });
    expect(m.warnings.some((x) => x.includes('inconsistent'))).toBe(true);
  });

  it('nulls memUsedMb when FreePhysicalMemory exceeds TotalVisibleMemorySize', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, OS: { ...WINDOWS_JSON.OS, FreePhysicalMemory: 99999999 } });
    expect(m.memTotalMb).toBe(32640); // still measured
    expect(m.memUsedMb).toBeNull(); // a negative "used" is a counter inconsistency
    expect(m.warnings.some((x) => x.includes('FreePhysicalMemory exceeds TotalVisibleMemorySize'))).toBe(true);
  });

  it('nulls swapUsedMb when FreeVirtualMemory exceeds TotalVirtualMemorySize', () => {
    const m = parseWindowsMetrics({ ...WINDOWS_JSON, OS: { ...WINDOWS_JSON.OS, FreeVirtualMemory: 99999999 } });
    expect(m.swapTotalMb).toBe(39936); // still measured
    expect(m.swapUsedMb).toBeNull();
    expect(m.warnings.some((x) => x.includes('FreeVirtualMemory exceeds TotalVirtualMemorySize'))).toBe(true);
  });
});

describe('buildMetricsCommand', () => {
  it('emits every labeled section and the fixed Linux commands', () => {
    const cmd = buildMetricsCommand('linux');
    for (const name of ['HOSTNAME', 'UPTIME', 'LOAD', 'CPU', 'MEM', 'DISK', 'PS']) {
      expect(cmd).toContain(`echo '===${name}==='`);
    }
    expect(cmd).toContain('hostname 2>/dev/null || uname -n');
    expect(cmd).toContain('cat /proc/uptime 2>/dev/null');
    expect(cmd).toContain('cat /proc/loadavg 2>/dev/null');
    expect(cmd).toContain('nproc 2>/dev/null');
    expect(cmd).toContain("grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached|SwapTotal|SwapFree):' /proc/meminfo 2>/dev/null");
    expect(cmd).toContain('df -P -x tmpfs -x devtmpfs -x overlay 2>/dev/null');
    expect(cmd).toContain('ps -eo comm=,pid=,%mem=,%cpu= --sort=-%mem 2>/dev/null | head -n 6');
  });

  it('wraps the Windows snapshot in -EncodedCommand', () => {
    const cmd = buildMetricsCommand('windows');
    expect(cmd.startsWith('powershell')).toBe(true);
    expect(cmd).toContain('EncodedCommand');
    // the encoded payload is what actually runs: assert on the decoded script
    const ps = decodePs(cmd);
    expect(ps).toContain("$ErrorActionPreference='SilentlyContinue'");
    expect(ps).toContain('$env:COMPUTERNAME');
    expect(ps).toContain('Get-CimInstance Win32_OperatingSystem');
    expect(ps).toContain('$env:NUMBER_OF_PROCESSORS');
    expect(ps).toContain("Win32_LogicalDisk -Filter 'DriveType=3'");
    expect(ps).toContain('Get-Process');
    expect(ps).toContain('ConvertTo-Json -Compress');
    // -Depth is not decoration: at 5.1's default depth of 2 the memory fields
    // never reach the parser, so the snapshot would be silently empty.
    expect(ps).toContain('-Depth');
    expect(ps).toContain('Now = (Get-Date)');
  });

  it('takes no caller input: the argument only selects between two constants', () => {
    // Exactly one parameter (the OS discriminant) and no string parameter, so
    // there is no caller value that could reach the command line. Pinning it:
    // an adversarial os value cannot alter the emitted command either — the
    // builder compares it to 'windows' and emits one of two fixed strings.
    expect(buildMetricsCommand.length).toBe(1);
    expect(buildMetricsCommand('linux')).toBe(buildMetricsCommand('linux'));
    expect(buildMetricsCommand('windows')).toBe(buildMetricsCommand('windows'));
    // A hostile value in the only parameter still cannot change the command.
    const asOs = (s: string): 'linux' => s as 'linux';
    expect(buildMetricsCommand(asOs('linux; reboot'))).toBe(buildMetricsCommand('linux'));
    expect(buildMetricsCommand(asOs(''))).toBe(buildMetricsCommand('linux'));
    // No interpolation leftovers. ("/dev/null" carries a real "null", so only
    // undefined/[object Object — the shapes a missed substitution produces.)
    expect(buildMetricsCommand('linux')).not.toMatch(/\bundefined\b|\[object Object/);
    expect(decodePs(buildMetricsCommand('windows'))).not.toMatch(/\bundefined\b|\[object Object/);
  });
});
});

describe('capability classification (from capability.test.ts)', () => {
// The decision table. `code` is the machine-readable reason; `reason` is prose
// for the operator, so these tests assert the code and only the facts the prose
// is required to carry.
const REFUSALS: Array<{ why: string; input: RdpProbeInput; code: RdpUnreason }> = [
  {
    why: 'declared false outranks every probe',
    input: { declared: false, tcpOpen: false, sshAlive: false },
    code: 'not-declared',
  },
  {
    why: 'declared false outranks a listener that is even open',
    input: { declared: false, tcpOpen: true, sshAlive: true, blankPasswordAccount: true, limitBlankPasswordUse: 1, nlaRequired: true },
    code: 'not-declared',
  },
  {
    why: 'nothing answered on either interface',
    input: { declared: true, tcpOpen: false, sshAlive: false },
    code: 'host-unreachable',
  },
  {
    // A host that is down is not a policy problem, so the blank-password signal
    // must not outrank it.
    why: 'host-unreachable outranks the blank-password signal',
    input: { declared: true, tcpOpen: false, sshAlive: false, blankPasswordAccount: true, limitBlankPasswordUse: 1, nlaRequired: true },
    code: 'host-unreachable',
  },
  {
    why: 'ssh answered but the listener is closed',
    input: { declared: true, tcpOpen: false, sshAlive: true },
    code: 'rdp-port-closed',
  },
  {
    why: 'a closed listener outranks the blank-password signal',
    input: { declared: true, tcpOpen: false, sshAlive: true, blankPasswordAccount: true, limitBlankPasswordUse: 1, nlaRequired: true },
    code: 'rdp-port-closed',
  },
  {
    why: 'the blank password was detected without reading the registry',
    input: { declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true },
    code: 'blank-password-policy',
  },
  {
    why: 'the n100 shape: open listener, live ssh, blank account, limit enforced, NLA required',
    input: { declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true, limitBlankPasswordUse: 1, nlaRequired: true },
    code: 'blank-password-policy',
  },
  {
    // The blank-password refusal is checked first; a limit value of 0 only means
    // policy is not enforced, which is not the same as the account being blank.
    why: 'a blank account refuses even with LimitBlankPasswordUse=0',
    input: { declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true, limitBlankPasswordUse: 0, nlaRequired: false },
    code: 'blank-password-policy',
  },
  {
    why: 'NLA demanded and an explicit absence of any credential',
    input: { declared: true, tcpOpen: true, sshAlive: true, nlaRequired: true, hasCredential: false },
    code: 'nla-credential-missing',
  },
];

// Each of these is the only rule that could refuse it, so an answer of "yes"
// here means no rule fired by accident.
const ACCEPTANCES: Array<{ why: string; input: RdpProbeInput }> = [
  { why: 'an open listener and a live ssh answer', input: { declared: true, tcpOpen: true, sshAlive: true } },
  // limitBlankPasswordUse on its own is a registry value, not a refusal: the
  // account has to be blank for policy to matter.
  { why: 'the blank-password limit is set but the account is not blank', input: { declared: true, tcpOpen: true, sshAlive: true, limitBlankPasswordUse: 1 } },
  // A missing credential is only refused when hasCredential is explicitly false.
  { why: 'NLA is required and no credential was reported missing', input: { declared: true, tcpOpen: true, sshAlive: true, nlaRequired: true } },
  { why: 'NLA is required and a credential resolves', input: { declared: true, tcpOpen: true, sshAlive: true, nlaRequired: true, hasCredential: true } },
  { why: 'no credential but NLA is not required', input: { declared: true, tcpOpen: true, sshAlive: true, nlaRequired: false, hasCredential: false } },
  // An open listener with no ssh reply is still RDP: only both-down is down.
  { why: 'the listener is open and only ssh is silent', input: { declared: true, tcpOpen: true, sshAlive: false } },
];

describe('classifyRdp', () => {
  it.each(REFUSALS)('$why: refuses with code $code', (row) => {
    const verdict = classifyRdp(row.input);
    expect(verdict.available).toBe(false);
    expect(verdict.code).toBe(row.code);
  });

  it.each(ACCEPTANCES)('$why: reports rdp as available', (row) => {
    expect(classifyRdp(row.input).available).toBe(true);
  });

  describe('the blank-password refusal carries its proof', () => {
    const n100: RdpProbeInput = { declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true, limitBlankPasswordUse: 1, nlaRequired: true };

    it('names LimitBlankPasswordUse and System error 1327', () => {
      const verdict = classifyRdp(n100);
      expect(verdict.available).toBe(false);
      expect(verdict.code).toBe('blank-password-policy');
      expect(verdict.reason).toContain('LimitBlankPasswordUse');
      expect(verdict.reason).toContain('1327');
      expect(verdict.reason).toContain('net use');
      expect(verdict.reason).toContain('UserAuthentication=1');
      expect(verdict.reason).toContain('Not a transport problem');
    });

    it('hands back the probe that produced the verdict', () => {
      const verdict = classifyRdp(n100);
      expect(verdict.evidence).toEqual({ declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true, limitBlankPasswordUse: 1, nlaRequired: true });
    });

    it('still names the policy when the registry value was unreadable', () => {
      const verdict = classifyRdp({ declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true });
      expect(verdict.available).toBe(false);
      expect(verdict.reason).toContain('typically LimitBlankPasswordUse');
      // The 1327 proof text is only claimed when the probe read lbp=1.
      expect(verdict.reason).not.toContain('1327');
    });
  });

  describe('the blank-password prose says only what the probe observed', () => {
    const blank: RdpProbeInput = { declared: true, tcpOpen: true, sshAlive: true, blankPasswordAccount: true };

    it('names the registry value when the probe read it as enforced', () => {
      const verdict = classifyRdp({ ...blank, limitBlankPasswordUse: 1 });
      expect(verdict.code).toBe('blank-password-policy');
      expect(verdict.reason).toContain('LimitBlankPasswordUse=1 (Windows default)');
    });

    it('hedges the registry when the probe did not read it', () => {
      const verdict = classifyRdp({ ...blank, nlaRequired: true });
      expect(verdict.available).toBe(false);
      expect(verdict.code).toBe('blank-password-policy');
      expect(verdict.reason).toContain('typically LimitBlankPasswordUse');
      // "Windows default" is only claimed when the value was actually observed.
      expect(verdict.reason.includes('Windows default')).toBe(false);
      expect(verdict.reason).toContain('(UserAuthentication=1)');
    });

    it('hedges the registry when the probe read a value that is not enforced', () => {
      const verdict = classifyRdp({ ...blank, limitBlankPasswordUse: 0 });
      expect(verdict.code).toBe('blank-password-policy');
      expect(verdict.reason).toContain('typically LimitBlankPasswordUse');
      expect(verdict.reason.includes('Windows default')).toBe(false);
    });

    it('only mentions NLA when the probe says it is required', () => {
      expect(classifyRdp(blank).reason.includes('UserAuthentication')).toBe(false);
    });
  });

  it('attaches no evidence to an answer of yes', () => {
    // Only refusals carry evidence: an availability answer has nothing to cite.
    expect(classifyRdp({ declared: true, tcpOpen: true, sshAlive: true }).evidence).toBeUndefined();
  });
});

describe('pickInterface', () => {
  const PICKS: Array<{ why: string; primary: string; alternates: string[]; reachable: Record<string, boolean>; expected: InterfacePick }> = [
    { why: 'the primary answers and there is nothing to fall back to', primary: '10.0.0.7', alternates: [], reachable: { '10.0.0.7': true }, expected: { address: '10.0.0.7', degraded: false } },
    { why: 'the primary answers even though an alternate would', primary: '10.0.0.7', alternates: ['10.0.0.9'], reachable: { '10.0.0.7': true, '10.0.0.9': true }, expected: { address: '10.0.0.7', degraded: false } },
    { why: 'the primary answers ahead of a longer alternate list', primary: '10.0.0.7', alternates: ['10.0.0.9', '10.0.0.11'], reachable: { '10.0.0.7': true, '10.0.0.9': true }, expected: { address: '10.0.0.7', degraded: false } },
    { why: 'a down primary falls to the only alternate, flagged degraded', primary: '10.0.0.7', alternates: ['10.0.0.9'], reachable: { '10.0.0.7': false, '10.0.0.9': true }, expected: { address: '10.0.0.9', degraded: true } },
    { why: 'the first reachable alternate wins over a later one', primary: '10.0.0.7', alternates: ['10.0.0.9', '10.0.0.11'], reachable: { '10.0.0.7': false, '10.0.0.9': false, '10.0.0.11': true }, expected: { address: '10.0.0.11', degraded: true } },
    { why: 'a primary nobody probed is treated as unreachable', primary: '10.0.0.7', alternates: ['10.0.0.9', '10.0.0.11'], reachable: { '10.0.0.9': true, '10.0.0.11': true }, expected: { address: '10.0.0.9', degraded: true } },
  ];

  it.each(PICKS)('$why: picks the best reachable interface', (row) => {
    expect(pickInterface(row.primary, row.alternates, row.reachable)).toEqual(row.expected);
  });

  it('returns no interface when the primary and every alternate are down', () => {
    expect(pickInterface('10.0.0.7', [], { '10.0.0.7': false })).toBeNull();
    expect(pickInterface('10.0.0.7', ['10.0.0.9', '10.0.0.11'], { '10.0.0.7': false, '10.0.0.9': false, '10.0.0.11': false })).toBeNull();
    // A primary nobody probed is not assumed reachable.
    expect(pickInterface('10.0.0.7', ['10.0.0.9'], { '10.0.0.9': false })).toBeNull();
  });

  it('does not offer an alternate that is not in the alternates list', () => {
    expect(pickInterface('10.0.0.7', [], { '10.0.0.7': false, '10.0.0.9': true })).toBeNull();
  });

  describe('reachability is an own property, not a prototype lookup', () => {
    it('does not mistake an inherited key for a reachable address', () => {
      // Any plain object inherits a truthy `constructor` from Object.prototype,
      // so a bare `reachable[name]` test would answer "reachable" here.
      const nobodyProbed: Record<string, boolean> = {};
      expect(pickInterface('constructor', [], nobodyProbed)).toBeNull();
      expect(pickInterface('constructor', ['valueOf', 'toString'], nobodyProbed)).toBeNull();
      expect(pickInterface('10.0.0.7', ['constructor'], { '10.0.0.7': false })).toBeNull();
    });

    it('still honours an own key that happens to be named constructor', () => {
      const own = JSON.parse('{"constructor": true}') as Record<string, boolean>;
      expect(pickInterface('constructor', [], own)).toEqual({ address: 'constructor', degraded: false });
    });
  });
});
});

describe('privilege classification (from privilege-classify.test.ts)', () => {
// Windows mandatory-integrity classification (registry.ts measurePrivilege).
// The S-1-16-<n> integrity SIDs are ORDERED - System 16384 > High 12288 >
// Medium 8192 > Low 4096 - so the classifier must COMPARE, not equality-test
// against High alone. A ps-sshd session authenticates as SYSTEM at System
// integrity (S-1-16-16384); the old `includes('S-1-16-12288')` check bucketed
// it as "standard-integrity (NOT elevated)" - inverted, in the dangerous
// direction (lead's field measurement on MSI: a working admin op reported
// below High). A second defect in the same path: consumers tested
// `privilege.includes('elevated')`, which matches the substring inside
// "NOT elevated", so a standard-integrity failure was given the hint "the
// token is elevated - check the arguments".

const SYSTEM_STDOUT =
  'GROUP INFORMATION\r\n' +
  '-----------------\r\n' +
  'Group Name    Mandatory Label\\System Mandatory Level\r\n' +
  'Type          Well-known group\r\n' +
  'SID           S-1-16-16384\r\n';

describe('windowsIntegrityLabel', () => {
  it('classifies System integrity (S-1-16-16384) as elevated, not standard', () => {
    const label = windowsIntegrityLabel(SYSTEM_STDOUT);
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(true);
    expect(label).toContain('elevated');
    expect(label).toContain('system');
  });

  it('classifies High integrity (S-1-16-12288) as elevated', () => {
    const label = windowsIntegrityLabel('Mandatory Label\\High Mandatory Level SID S-1-16-12288');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(true);
    expect(label).toContain('high');
  });

  it('picks the highest label when several appear (max wins)', () => {
    const label = windowsIntegrityLabel('S-1-16-8192 on one line and S-1-16-16384 on another');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(true);
    expect(label).toContain('system');
  });

  it('reports Medium integrity as NOT elevated and names the level', () => {
    const label = windowsIntegrityLabel('Mandatory Label\\Medium Mandatory Level SID S-1-16-8192');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(false);
    expect(label).toContain('medium');
    expect(label).toContain('NOT elevated');
  });

  it('reports Low integrity as NOT elevated', () => {
    const label = windowsIntegrityLabel('S-1-16-4096');
    expect(label).not.toBeNull();
    expect(isPrivileged(label!)).toBe(false);
    expect(label).toContain('low');
  });

  it('returns null when no integrity label is present (caller keeps "not measured")', () => {
    expect(windowsIntegrityLabel('whoami output without any S-1-16 group')).toBeNull();
  });

  it('uses transport-neutral hint language (the path serves non-sshd servers too)', () => {
    const label = windowsIntegrityLabel('S-1-16-8192')!;
    expect(label).not.toContain('sshd');
  });
});

describe('isPrivileged (consumer-side check)', () => {
  it('rejects the old inverted case: a NOT-elevated label must not read as privileged', () => {
    // Pre-fix consumers used includes('elevated'), which matched the
    // substring inside "NOT elevated" and printed "the token is elevated"
    // as the failure hint for a standard-integrity token.
    expect(
      isPrivileged('standard-integrity (NOT elevated; admin effect needs an elevated session token on the target)'),
    ).toBe(false);
  });

  it('accepts elevated labels and root', () => {
    expect(isPrivileged('elevated-high-integrity')).toBe(true);
    expect(isPrivileged('elevated-system-integrity')).toBe(true);
    expect(isPrivileged('root')).toBe(true);
  });

  it('rejects unmeasured and non-root results', () => {
    expect(isPrivileged('not measured (introspection unavailable)')).toBe(false);
    expect(isPrivileged('non-root (uid 1000; sudo may still work if passwordless)')).toBe(false);
  });
});
});
