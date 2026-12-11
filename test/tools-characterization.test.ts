// tools-characterization.test.ts — the five tool-surfaces characterization suites
// merged into one file so the fast tier builds the registry graph once for all
// of them. Domains, in order: file_*, monitor_*, rdp_*, shell_*, win_*/windows.
// Every describe title, assertion, and fixture is the verbatim body of its
// original file — provenance per domain:
//   file_*    <- file-tools-characterization.test.ts
//   monitor_* <- monitor-tools-characterization.test.ts
//   rdp_*     <- rdp-tools-characterization.test.ts (mock header kept top-level)
//   shell_*   <- shell-tools-characterization.test.ts
//   win_*     <- win-tools-characterization.test.ts
// rdpex-nullguard.test.ts is deliberately NOT merged here: it mocks msrdpex.js
// with a different shape than the rdp domain's DLL-seam mock.
import { describe, it, expect, beforeEach, afterEach, beforeAll, afterAll, vi } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { SshTransport, type ExecResult } from '../src/transports/ssh.js';
import type { ControlConfig } from '../src/config/schema.js';
import { ControlError } from '../src/errors.js';
import { EventMonitor, describeEventSinkPolicy } from '../src/transports/monitor.js';
import { DLL_PATH_DEFAULT } from '../src/transports/msrdpex.js';

// --- rdp domain: hoisted koffi/DLL seams (must stay top-level) ---

// koffi metadata fakes for the fast tier. The fast config aliases koffi to a
// stub whose load()/sizeof() throw loudly (real FFI belongs in test-integration),
// but the REAL msrdpex.connect runs here and sizes its GUID buffer through
// koffi.sizeof before the mocked DllGetClassObject is ever reached. This mock
// supplies exactly the metadata surface that path touches — nothing else:
// every DLL seam is mocked below, so load() staying a loud throw is the point.
// sizeof()=16 matches MsRdpEx_GUID's real wire size (a GUID); the tests never
// assert on buffer sizing, only on what the folded error and disclosures say.
const koffiMeta = vi.hoisted(() => ({
  struct: (name: string, fields: unknown) => ({ __koffi: 'struct', name, fields }),
  array: (type: string, n: number) => ({ __koffi: 'array', type, n }),
  sizeof: () => 16,
  encode: () => undefined,
  decode: () => 0n,
  proto: () => ({ __koffi: 'proto' }),
  load: () => {
    throw new Error('koffi.load must not be reached — every DLL seam is mocked in this file');
  },
}));
vi.mock('koffi', () => ({ default: koffiMeta }));

// --- transport seams -------------------------------------------------------
// wininput: keep the real VK table (spread), stub the five window functions.
const win = vi.hoisted(() => ({
  findAllWindows: vi.fn(),
  mouseClick: vi.fn(),
  keyPress: vi.fn(),
  hotkey: vi.fn(),
  typeText: vi.fn(),
}));
vi.mock('../src/transports/wininput.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/wininput.js')>();
  return {
    ...orig,
    findAllWindows: win.findAllWindows,
    mouseClick: win.mouseClick,
    keyPress: win.keyPress,
    hotkey: win.hotkey,
    typeText: win.typeText,
  };
});

// winsnapshot: captureWindowPng returns a fixed buffer; the write path is
// registry-side (writeFileSync) and runs for real.
const snap = vi.hoisted(() => ({ captureWindowPng: vi.fn() }));
vi.mock('../src/transports/winsnapshot.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/winsnapshot.js')>();
  return { ...orig, captureWindowPng: snap.captureWindowPng };
});

// msrdpex: only the DLL/COM seams are stubbed — RdpSessionManager itself
// (registry.ts) runs for real, including its honest connected=false paths.
// mode 'fail' reproduces the acceptance-box HRESULT; mode 'hwnd' walks the
// full create -> GetInputWindow path so a host ends up with a recorded hwnd
// (the "control created with an input window, but no live session" state).
const msrdp = vi.hoisted(() => ({ mode: 'fail' as 'fail' | 'hwnd' }));
vi.mock('../src/transports/msrdpex.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/msrdpex.js')>();
  const fake = (ptr: bigint) => ({
    ptr,
    vtbl: 0n,
    slot: () => () => 0,
    release: () => {},
    queryInterface: () => {
      throw new Error('queryInterface must not be reached in the characterization');
    },
  });
  return {
    ...orig,
    loadOle32: () => ({ CoInitializeEx: () => 0, CoUninitialize: () => {} }),
    loadMsRdpEx: () =>
      msrdp.mode === 'fail'
        ? { DllGetClassObject: () => 0x80040111 }
        : {
            DllGetClassObject: (_rclsid: Buffer, _riid: Buffer, ppvOut: Buffer) => {
              ppvOut.writeBigUInt64LE(0x1234n);
              return 0;
            },
            Instance_GetInputWindow: (_instance: unknown, hwndOut: Buffer) => {
              hwndOut.writeBigUInt64LE(0xabcdn);
              return 0;
            },
          },
    wrapCom: (ptr: bigint) => fake(ptr),
    createInstanceViaFactory: () => fake(0x5678n),
  };
});

describe('file_* tools (from file-tools-characterization.test.ts)', () => {
interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let execImpl: (cmd: string) => Promise<ExecResult>;
let listDirImpl: (remotePath: string) => Promise<unknown[]>;
const uploads: Array<[string, string]> = [];
const downloads: Array<[string, string]> = [];

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';

const result = (over: Partial<ExecResult> = {}): ExecResult => ({
  stdout: '',
  stderr: '',
  code: 0,
  signal: null,
  truncated: false,
  timedOut: false,
  durationMs: 1,
  ...over,
});

// Registration + host seeding hoisted out of the per-test path: the audit for
// this merge showed no test body in any of the four hoisted domains touches a
// host_* tool (they are called only in the seed below), so one registration
// per domain is isolation-equivalent to the old per-test registerTools — the
// host store is read-only after seeding. Per-test mutable state stays per-test;
// the stub closures read it live. (The monitor_* domain is NOT hoisted: its
// tests start monitors, and per-test dispose is part of that lifecycle.)
beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-filechar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async (_h: unknown, _addr: string, cmd: string) => execImpl(cmd),
    listDir: async (_h: unknown, _addr: string, remotePath: string) => listDirImpl(remotePath),
    uploadFile: async (_h: unknown, _addr: string, localPath: string, remotePath: string) => {
      uploads.push([localPath, remotePath]);
      return { bytes: 4 };
    },
    downloadFile: async (_h: unknown, _addr: string, remotePath: string, localPath: string) => {
      downloads.push([remotePath, localPath]);
      return { bytes: 9 };
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.10', os: 'linux'  } });
});

afterAll(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  uploads.length = 0;
  downloads.length = 0;
  execImpl = async () => result();
  listDirImpl = async () => [];
});

describe('file_list characterization', () => {
  it('renders entries and pins the structured payload verbatim', async () => {
    listDirImpl = async () => [
      { name: 'a.log', type: 'file', size: 12, mode: 'rw-r--r--', mtime: 1 },
      { name: 'sub', type: 'dir', mode: 'rwxr-xr-x', mtime: 2 },
    ];
    const r = await tools.get('file_find')!.cb({ args: { action: 'list', host: 'box', path: '/srv' } });
    const t = text(r);
    expect(t).toContain('2 entries in /srv on box');
    expect(t).toContain('file a.log 12B');
    expect(t).toContain('dir sub');
    expect(r.structuredContent).toEqual({
      host: 'box',
      remotePath: '/srv',
      total: 2,
      shown: 2,
      truncated: false,
      entries: [
        { name: 'a.log', type: 'file', size: 12, mode: 'rw-r--r--', mtime: 1 },
        { name: 'sub', type: 'dir', mode: 'rwxr-xr-x', mtime: 2 },
      ],
    });
  });

  it('caps at 500 entries, says so, and keeps the true total', async () => {
    listDirImpl = async () =>
      Array.from({ length: 501 }, (_, i) => ({ name: `f${i}`, type: 'file', size: i, mode: 'rw', mtime: i }));
    const r = await tools.get('file_find')!.cb({ args: { action: 'list', host: 'box', path: '/big' } });
    const sc = r.structuredContent!;
    expect(sc.total).toBe(501);
    expect(sc.shown).toBe(500);
    expect(sc.truncated).toBe(true);
    expect((sc.entries as unknown[]).length).toBe(500);
    expect(text(r)).toContain('showing first 500');
  });
});

describe('file_glob characterization', () => {
  it('parses find records newest-first and pins the payload', async () => {
    execImpl = async () => result({ stdout: '1700000002\t/srv/b.log\0' + '1700000001\t/srv/a.log\0' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'glob', host: 'box', pattern: '*.log', path: '/srv', maxResults: 200, timeoutMs: 30000 },
    });
    const t = text(r);
    expect(t).toContain('2 file(s) matching *.log under /srv on box');
    expect(t).toContain('/srv/b.log');
    expect(t).toContain('/srv/a.log');
    expect(r.structuredContent).toEqual({
      host: 'box',
      root: '/srv',
      pattern: '*.log',
      matches: 2,
      totalSeen: 2,
      capped: false,
      truncatedOutput: false,
      files: [
        { path: '/srv/b.log', mtimeMs: 1700000002000 },
        { path: '/srv/a.log', mtimeMs: 1700000001000 },
      ],
    });
  });

  it('keeps totalSeen distinct from matches when capped', async () => {
    execImpl = async () =>
      result({ stdout: '1700000003\t/srv/c.log\0' + '1700000002\t/srv/b.log\0' + '1700000001\t/srv/a.log\0' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'glob', host: 'box', pattern: '*.log', path: '/srv', maxResults: 2, timeoutMs: 30000 },
    });
    const sc = r.structuredContent!;
    expect(sc.matches).toBe(2);
    expect(sc.totalSeen).toBe(3);
    expect(sc.capped).toBe(true);
    expect(text(r)).toContain('3 matched, showing the newest 2');
  });
});

describe('file_search characterization', () => {
  it('parses path:line:text (colon-safe) and pins the payload', async () => {
    execImpl = async () => result({ stdout: 'srv/a.log:2:needle here\nsrv/b.log:9:another:colon\n' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'search', host: 'box', regex: 'needle', path: '.', maxResults: 200, timeoutMs: 30000 },
    });
    expect(r.structuredContent).toEqual({
      host: 'box',
      root: '.',
      pattern: 'needle',
      include: null,
      matches: 2,
      totalSeen: 2,
      capped: false,
      truncatedOutput: false,
      exitCode: 0,
      results: [
        { path: 'srv/a.log', line: 2, text: 'needle here' },
        { path: 'srv/b.log', line: 9, text: 'another:colon' },
      ],
    });
    expect(text(r)).toContain('2 match(es) for needle under . on box');
  });

  it('reports grep exit 1 as success-with-no-results, never a failure', async () => {
    execImpl = async () => result({ code: 1 });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'search', host: 'box', regex: 'needle', path: '.', maxResults: 200, timeoutMs: 30000 },
    });
    expect(r.isError).toBeUndefined();
    const sc = r.structuredContent!;
    expect(sc.matches).toBe(0);
    expect(sc.exitCode).toBe(1);
    expect(text(r)).toContain('0 match(es)');
    expect(text(r)).toContain('[grep exit 1 = no matches]');
  });

  it('refuses a real remote failure (exit >= 2) with code and hint', async () => {
    execImpl = async () => result({ code: 2, stderr: 'permission denied' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'search', host: 'box', regex: 'needle', path: '.', maxResults: 200, timeoutMs: 30000 },
    });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('file_find search in . on box: exit 2');
    const sc = r.structuredContent as { code: string; detail: { exitCode: number; root: string } };
    expect(sc.code).toBe('REMOTE_ERROR');
    expect(sc.detail.exitCode).toBe(2);
    expect(sc.detail.root).toBe('.');
  });
});

describe('file_upload characterization', () => {
  it('catches a missing local source locally, before any transfer', async () => {
    const missing = join(dir, 'no-such-file.bin');
    const r = await tools.get('file_transfer')!.cb({ description: 'shipping a fixture', args: { action: 'upload', host: 'box', remotePath: '/srv/x', localPath: missing } });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('Local source does not exist');
    const sc = r.structuredContent as { code: string; detail: { localPath: string } };
    expect(sc.code).toBe('BAD_ARGS');
    expect(sc.detail.localPath).toBe(missing);
    expect(uploads).toHaveLength(0);
  });

  it('refuses an existing remote destination unless overwrite:true, then transfers', async () => {
    // The `test -e` probe answers "exists": every destination is taken.
    execImpl = async () => result({ code: 0 });
    const local = join(dir, 'src.bin');
    writeFileSync(local, 'abcd');
    const blocked = await tools.get('file_transfer')!.cb({ description: 'shipping a fixture', args: { action: 'upload', host: 'box', remotePath: '/srv/x', localPath: local } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toContain('Remote destination already exists');
    expect(text(blocked)).toContain('Pass overwrite:true');
    expect(uploads).toHaveLength(0);
    const sent = await tools.get('file_transfer')!.cb({
      description: 'shipping a fixture',
      args: { action: 'upload', host: 'box', remotePath: '/srv/x', localPath: local, overwrite: true },
    });
    expect(text(sent)).toContain(`uploaded 4 bytes from ${local} to /srv/x on box`);
    expect(sent.structuredContent).toEqual({ host: 'box', remotePath: '/srv/x', localPath: local, bytes: 4 });
    expect(uploads).toEqual([[local, '/srv/x']]);
  });
});

describe('file_download characterization', () => {
  it('refuses an existing local destination unless overwrite:true, then downloads', async () => {
    const dest = join(dir, 'dest.bin');
    writeFileSync(dest, 'x');
    const blocked = await tools.get('file_transfer')!.cb({ description: 'pulling a report', args: { action: 'download', host: 'box', remotePath: '/srv/x', localPath: dest } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toContain('Local destination already exists');
    expect(text(blocked)).toContain('Pass overwrite:true');
    expect(downloads).toHaveLength(0);
    const got = await tools.get('file_transfer')!.cb({
      description: 'pulling a report',
      args: { action: 'download', host: 'box', remotePath: '/srv/x', localPath: dest, overwrite: true },
    });
    expect(text(got)).toContain(`downloaded 9 bytes from /srv/x to ${dest}`);
    expect(got.structuredContent).toEqual({ host: 'box', remotePath: '/srv/x', localPath: dest, bytes: 9 });
    expect(downloads).toEqual([['/srv/x', dest]]);
  });
});
});

describe('monitor_* tools (from monitor-tools-characterization.test.ts)', () => {
interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

const CFG = {
  hosts: [
    {
      name: 'evbox',
      address: '192.0.2.90',
      os: 'windows',
      ssh: { user: 'op' },
      alternateAddresses: [],
      capabilities: { rdp: false },
    },
  ],
  // The real schema prefaults safety; the fixture must carry it too.
  safety: { refuseSelfSevering: true },
} as unknown as ControlConfig;

const b64 = (json: string): string => Buffer.from(json, 'utf8').toString('base64');

function okResult(over: Partial<ExecResult> = {}): ExecResult {
  return { stdout: '', stderr: '', code: 0, signal: null, truncated: false, timedOut: false, durationMs: 1, ...over };
}

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let execCalls: string[];
let execQueue: Partial<ExecResult>[];

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

// NOT hoisted like the other four domains: these tests start real EventMonitor
// pollers, and the per-test dispose() is part of their lifecycle — a poller
// outliving its test would drain the shared execQueue. Per-test registration
// is the isolation mechanism here, not waste.
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-monchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  execCalls = [];
  execQueue = [];
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async (_host: unknown, _address: string, command: string) => {
      execCalls.push(command);
      const queued = execQueue.shift();
      if (queued) return okResult(queued);
      // Default fixtures: Windows answers an empty-parseable baseline, the
      // journal answers an empty clean poll. Both prime cleanly.
      if (command.startsWith('powershell')) return okResult({ stdout: b64('[]') });
      return okResult();
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, CFG, sshStub);
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'linbox', address: '192.0.2.91', os: 'linux', user: 'op'  } });
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'evbox2', address: '192.0.2.92', os: 'windows', user: 'op'  } });
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.useRealTimers();
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

describe('monitor_start characterization', () => {
  it('fresh start at the default cadence baselines once and pins the sink-policy text', async () => {
    const r = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      `monitor evbox: watching every 30000ms; the first poll only baselines existing records, so only events after now are reported. Drain with the events action. ${describeEventSinkPolicy()}`,
    );
    expect(sc(r)).toEqual({ host: 'evbox', intervalMs: 30000 });
    expect(execCalls).toHaveLength(1);
    expect(execCalls[0].startsWith('powershell -NoProfile -EncodedCommand ')).toBe(true);
  });

  it('re-starting without intervalMs on a watched host is a no-op with no new baseline', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('monitor evbox: already watching every 30000ms (no-op; no new baseline). Drain with the events action.');
    expect(sc(r)).toEqual({ host: 'evbox', intervalMs: 30000, noop: true });
    // The no-op path runs no poll: still exactly the one baseline from before.
    expect(execCalls).toHaveLength(1);
  });

  it('passing intervalMs re-creates the monitor and says baselines reset and queued events dropped', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox', intervalMs: 5000 } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      `monitor evbox: monitor re-created at every 5000ms (all watched-host baselines reset; previously queued events dropped). Drain with the events action. ${describeEventSinkPolicy()}`,
    );
    expect(sc(r)).toEqual({ host: 'evbox', intervalMs: 5000, restartFailed: [] });
    // Old baseline + new baseline on the replacement monitor.
    expect(execCalls).toHaveLength(2);
  });

  it('the re-creation re-watches the other watched hosts and names them', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'linbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox', intervalMs: 5000 } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('Re-watched other hosts: linbox.');
    expect(sc(r)).toMatchObject({ intervalMs: 5000, restartFailed: [] });
    // evbox baseline, linbox baseline, then subject-first re-attach: evbox, linbox.
    expect(execCalls).toHaveLength(4);
  });

  it('a failed re-creation names the failed host instead of reporting a clean restart', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    execQueue.push({ code: 1, stdout: '', stderr: 'query refused' });
    const r = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox', intervalMs: 5000 } });
    // The tool reports the partial failure; it does not throw.
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('RESTART FAILED for: evbox: No system log source on "evbox": query refused');
    expect(sc(r)).toMatchObject({ restartFailed: ['evbox: No system log source on "evbox": query refused'] });
    // Honest end state: the old monitor is gone and nothing is watched now.
    const l = await tools.get('monitor')!.cb({ args: { action: 'list' } });
    expect(text(l)).toBe('no hosts are being watched');
  });

  it('a refused baseline at fresh start surfaces CAPABILITY_UNAVAILABLE, not a fake watch', async () => {
    execQueue.push({ code: 1, stdout: '', stderr: 'no journal here' });
    const r = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
    expect(String(sc(r).message)).toContain('No system log source on "evbox": no journal here');
    expect(sc(r).hint).toBeTruthy();
  });
});

describe('monitor_stop characterization', () => {
  it('stops a watched host and says queued events were dropped', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'stop', host: 'evbox' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('monitor evbox: stopped (any queued undrained events were dropped)');
    expect(sc(r)).toEqual({ host: 'evbox' });
  });

  it('refuses to stop a host that is not watched, with the watched list in the refusal', async () => {
    const r = await tools.get('monitor')!.cb({ args: { action: 'stop', host: 'evbox2' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('host "evbox2" is not being watched; nothing to stop. The list action shows which hosts are watched.');
    expect(sc(r).detail).toEqual({ host: 'evbox2', watched: [] });
    expect(sc(r).hint).toBeTruthy();
  });
});

describe('monitor_list characterization', () => {
  it('empty monitor lists nothing', async () => {
    const r = await tools.get('monitor')!.cb({ args: { action: 'list' } });
    expect(text(r)).toBe('no hosts are being watched');
    expect(sc(r)).toEqual({ watched: [] });
  });

  it('a primed watch is listed as primed', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'list' } });
    expect(text(r)).toBe('evbox (primed)');
    expect(sc(r)).toEqual({ watched: [{ name: 'evbox', primed: true }] });
  });

  it('an unusable baseline leaves the watch listed as unprimed re-baselining', async () => {
    execQueue.push({ code: null, stdout: '', timedOut: true });
    const start = await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    // A timed-out baseline is NOT a failure to start: the watch stays up, unprimed.
    expect(start.isError).toBeUndefined();
    const r = await tools.get('monitor')!.cb({ args: { action: 'list' } });
    expect(text(r)).toBe('evbox (unprimed - re-baselining)');
    expect(sc(r)).toEqual({ watched: [{ name: 'evbox', primed: false }] });
  });
});

describe('monitor_events characterization', () => {
  it('draining with nothing watched refuses instead of reading as no events', async () => {
    const r = await tools.get('monitor')!.cb({ args: { action: 'events' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('no hosts are being watched, so there are no events to drain; run the start action first.');
    expect(sc(r).detail).toEqual({ watched: [] });
    expect(sc(r).hint).toBeTruthy();
  });

  it('an all-hosts drain of a primed quiet host says exactly that', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'events' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('no new events since the last drain');
    expect(sc(r)).toEqual({ count: 0, dropped: 0, events: [], watched: [{ name: 'evbox', primed: true }] });
  });

  it('an all-hosts drain names unprimed hosts instead of reading as all-quiet', async () => {
    execQueue.push({ code: null, stdout: '', timedOut: true });
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'events' } });
    expect(text(r)).toContain('no new events since the last drain');
    expect(text(r)).toContain('NOTE: not yet primed (re-baselining; no events can be queued until a usable poll): evbox');
  });

  it('a per-host drain of an unwatched host refuses and shows what IS watched', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'events', host: 'evbox2' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(
      'host "evbox2" is not being watched (watched: evbox); an empty drain here does not mean "no events", it means this host is not monitored.',
    );
    expect(sc(r).detail).toEqual({ host: 'evbox2', watched: [{ name: 'evbox', primed: true }] });
    expect(sc(r).hint).toBeTruthy();
  });

  it('a per-host drain of a primed quiet host says quiet', async () => {
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'events', host: 'evbox' } });
    expect(text(r)).toBe('no new events from evbox since the last drain');
    expect(sc(r)).toEqual({ count: 0, dropped: 0, primed: true, events: [] });
  });

  it('a per-host drain of an unprimed host says NOT YET PRIMED verbatim', async () => {
    execQueue.push({ code: null, stdout: '', timedOut: true });
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    const r = await tools.get('monitor')!.cb({ args: { action: 'events', host: 'evbox' } });
    expect(text(r)).toBe(
      'no queued events from evbox - but evbox is watched and NOT YET PRIMED: its baseline poll was unusable (failed/timed-out/unparseable) and it re-baselines on the next tick, so until a poll succeeds no events can be queued at all. This empty drain is NOT evidence of a quiet host.',
    );
    expect(sc(r)).toEqual({ count: 0, dropped: 0, primed: false, events: [] });
  });

  it('a queued event drains as one formatEvent line and clears', async () => {
    vi.useFakeTimers();
    execQueue.push({ stdout: b64('[]') });
    execQueue.push({
      stdout: b64(
        JSON.stringify([
          { Timestamp: '2026-01-01T00:00:00Z', Level: 2, ProviderName: 'DiskTest', Message: 'disk about to fail', RecordId: 42 },
        ]),
      ),
    });
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    // The second (scheduled) poll brings the new RecordId; the baseline itself
    // emitted nothing.
    await vi.advanceTimersByTimeAsync(30000);
    const r = await tools.get('monitor')!.cb({ args: { action: 'events', host: 'evbox' } });
    expect(text(r)).toBe('evbox [error] DiskTest: disk about to fail');
    expect(sc(r)).toMatchObject({
      count: 1,
      dropped: 0,
      primed: true,
      events: [
        {
          host: 'evbox',
          source: 'eventlog',
          level: 'error',
          category: 'DiskTest',
          summary: 'disk about to fail',
          timestamp: '2026-01-01T00:00:00Z',
        },
      ],
    });
    // Drained means cleared: the next drain is quiet again.
    const again = await tools.get('monitor')!.cb({ args: { action: 'events', host: 'evbox' } });
    expect(text(again)).toBe('no new events from evbox since the last drain');
  });
});

describe('monitor getter discipline', () => {
  it('a restart replaces the live monitor and dispose reaches the replacement, not the orphan', async () => {
    const disposeSpy = vi.spyOn(EventMonitor.prototype, 'dispose');
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox' } });
    await tools.get('monitor')!.cb({ args: { action: 'start', host: 'evbox', intervalMs: 5000 } });
    // The intervalMs path disposed the original monitor exactly once...
    expect(disposeSpy).toHaveBeenCalledTimes(1);
    const orphan = disposeSpy.mock.instances[0];
    // ...and actions AFTER the restart must reach the LIVE monitor, not the
    // orphan: stopping still works, which it would not against the dead one.
    const stop = await tools.get('monitor')!.cb({ args: { action: 'stop', host: 'evbox' } });
    expect(text(stop)).toBe('monitor evbox: stopped (any queued undrained events were dropped)');
    // The registerTools dispose closure reaches the REPLACEMENT monitor.
    await dispose!();
    expect(disposeSpy).toHaveBeenCalledTimes(2);
    const replacement = disposeSpy.mock.instances[1];
    expect(replacement).not.toBe(orphan);
    disposeSpy.mockRestore();
  });
});
});

describe('rdp_* tools (from rdp-tools-characterization.test.ts)', () => {
interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

// rdpbox is declared in the config WITH rdp (so rdpWindowHwnd may fall through
// to the class scan); plainbox exists only in the sticky store, which pins the
// fact that the rdp-capability lookup reads cfg.hosts, not the store.
const CFG = {
  hosts: [
    {
      name: 'rdpbox',
      address: '192.0.2.90',
      os: 'windows',
      ssh: { user: 'op' },
      rdp: { user: 'op' },
      alternateAddresses: [],
      capabilities: { rdp: true },
    },
  ],
  // The real schema prefaults safety; the fixture must carry it too.
  safety: { refuseSelfSevering: true },
} as unknown as ControlConfig;

const DISCLOSURE_LIMITATION =
  'in-process MsRdpEx hosting cannot hold an RDP session on this machine; open an RDP window on the control host (e.g. mstsc) and the rdp_* tools act on that window';
const DISCLOSURE_NO_SESSION =
  'No live session: this server cannot open a scripted RDP session in-process on this host. To drive a desktop, open an RDP window on the control machine first (e.g. mstsc); then the rdp_* tools act on that window. disconnect only clears our recorded state (MsRdpEx exports no terminate API).';
const NO_WINDOW_TEXT =
  'no RDP window to act on: no "AxHostWindow" window is open and rdp_connect has not recorded an hwnd for this host. Run rdp_connect first, and host_probe (action "status") to see whether RDP is refused by policy.';
const MULTI_WINDOW_TEXT =
  '2 RDP windows are open and none is recorded for host "rdpbox"; rdp_* tools refuse to guess which session to drive. Connect through this server (rdp_connect) so the window handle is tracked per host.';
const NO_RDP_CONFIG_TEXT =
  'no RDP window for host "plainbox": it has no rdp configured and rdp_connect recorded nothing. Run host_probe (action "status") to see whether RDP is refused by policy.';

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

// Post-merge dispatch: the input quartet (screenshot/click/key/type) lives
// under rdp_input's action union; rdp_connect is unchanged.
const input = (action: string, args: Record<string, unknown>) =>
  tools.get('rdp_input')!.cb({ args: { action, ...args } });

// NOT hoisted: these tests drive an RdpSessionManager whose in-memory session
// state must be fresh per test, so per-test registerTools is the isolation
// mechanism (hoisting it made the session-path tests see a dirty manager). The
// mock resets below are likewise per-test.
beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-rdpchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  msrdp.mode = 'fail';
  win.findAllWindows.mockReset();
  win.mouseClick.mockReset();
  win.keyPress.mockReset();
  win.hotkey.mockReset();
  win.typeText.mockReset();
  snap.captureWindowPng.mockReset();
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async () => {
      throw new Error('no ssh transport in the rdp characterization');
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, CFG, sshStub);
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'rdpbox', address: '192.0.2.90', os: 'windows', user: 'op'  } });
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'plainbox', address: '192.0.2.91', os: 'windows', user: 'op'  } });
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

describe('rdp_connect characterization', () => {
  it('status on a never-attempted host reports the fresh state and the in-process disclosure verbatim', async () => {
    const r = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'status' });
    expect(r.isError).toBeUndefined();
    expect(sc(r).state).toEqual({
      host: 'rdpbox',
      attempted: false,
      connected: false,
      hwnd: null,
      lastError: 'no connect has been attempted for this host',
      updatedAt: 0,
    });
    expect(text(r)).toBe('rdp rdpbox: connected=false attempted=false lastError=no connect has been attempted for this host');
    // The disclosure strings ARE the contract: pinned byte-identically.
    expect(sc(r).inProcessLimitation).toBe(DISCLOSURE_LIMITATION);
    expect(sc(r).note).toBe(DISCLOSURE_NO_SESSION);
  });

  it('connect folds a failed control creation into lastError and never claims a session', async () => {
    const r = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'connect' });
    expect(r.isError).toBeUndefined();
    const st = sc(r).state as Record<string, unknown>;
    expect(st).toMatchObject({ host: 'rdpbox', attempted: true, connected: false, hwnd: null });
    expect(String(st.lastError)).toContain('MsRdpEx connect failed');
    expect(String(st.lastError)).toContain(DLL_PATH_DEFAULT);
    expect(String(st.lastError)).toContain('0x80040111');
    expect(text(r)).toContain('connected=false attempted=true');
    expect(text(r)).toContain('lastError=MsRdpEx connect failed');
    expect(sc(r).inProcessLimitation).toBe(DISCLOSURE_LIMITATION);
    expect(sc(r).note).toBe(DISCLOSURE_NO_SESSION);
  });

  it('disconnect clears the attempt and records no error', async () => {
    await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'connect' });
    const r = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'disconnect' });
    expect(sc(r).state).toEqual({
      host: 'rdpbox',
      attempted: false,
      connected: false,
      hwnd: null,
      lastError: null,
      updatedAt: expect.any(Number),
    });
    expect(text(r)).toBe('rdp rdpbox: connected=false attempted=false (no error recorded)');
    expect(sc(r).note).toBe(DISCLOSURE_NO_SESSION);
  });
});

describe('rdp_screenshot characterization', () => {
  it('refuses a relative outputPath as BAD_ARGS before any window work', async () => {
    const r = await input('screenshot', { host: 'rdpbox', outputPath: 'rel.png' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('outputPath must be an absolute local path');
    expect(sc(r).detail).toEqual({ outputPath: 'rel.png' });
    expect(sc(r).hint).toBeTruthy();
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
  });

  it('refuses an existing destination without overwrite and leaves the bytes untouched', async () => {
    const target = join(dir, 'shot.png');
    writeFileSync(target, 'PRE-EXISTING');
    const r = await input('screenshot', { host: 'rdpbox', outputPath: target });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(String(sc(r).message)).toContain('overwrite:true');
    expect(sc(r).detail).toEqual({ outputPath: target });
    expect(sc(r).hint).toBeTruthy();
    // The guard fires BEFORE hwnd resolution: no window work at all.
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
    expect(readFileSync(target, 'utf8')).toBe('PRE-EXISTING');
  });

  it('reports the zero-window case with the run-rdp_connect-first text and writes nothing', async () => {
    win.findAllWindows.mockReturnValue([]);
    const out = join(dir, 'never.png');
    const r = await input('screenshot', { host: 'rdpbox', outputPath: out });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(NO_WINDOW_TEXT);
    expect(sc(r).detail).toEqual({ host: 'rdpbox' });
    expect(sc(r).hint).toBeTruthy();
    expect(win.findAllWindows).toHaveBeenCalledWith({ className: 'AxHostWindow' });
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
    expect(existsSync(out)).toBe(false);
  });

  it('names the candidate count and refuses to guess when several windows match', async () => {
    win.findAllWindows.mockReturnValue([101, 202]);
    const r = await input('screenshot', { host: 'rdpbox', outputPath: join(dir, 'never.png') });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(MULTI_WINDOW_TEXT);
    expect(sc(r).detail).toEqual({ host: 'rdpbox', candidates: [101, 202] });
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
  });

  it('reports the no-rdp-config refusal for a host the config never declared', async () => {
    // plainbox lives only in the sticky store: the capability lookup reads
    // cfg.hosts, so the class scan must never run for it.
    win.findAllWindows.mockReturnValue([999]);
    const r = await input('screenshot', { host: 'plainbox', outputPath: join(dir, 'never.png') });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(NO_RDP_CONFIG_TEXT);
    expect(sc(r).detail).toEqual({ host: 'plainbox' });
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
  });

  it('writes the single matching window and reports the measured byte count', async () => {
    win.findAllWindows.mockReturnValue([303]);
    const png = Buffer.from('PNGDATA');
    snap.captureWindowPng.mockReturnValue(png);
    const out = join(dir, 'ok.png');
    const r = await input('screenshot', { host: 'rdpbox', outputPath: out });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(`wrote ${png.length} bytes of PNG to ${out} (window 303)`);
    expect(sc(r)).toEqual({ host: 'rdpbox', outputPath: out, hwnd: 303, bytes: png.length });
    expect(snap.captureWindowPng).toHaveBeenCalledWith(303);
    expect(readFileSync(out)).toEqual(png);
  });
});

describe('rdp_click characterization', () => {
  it('prefers the hwnd rdp_connect recorded for the host over the class scan', async () => {
    msrdp.mode = 'hwnd';
    const conn = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'connect' });
    expect((sc(conn).state as { hwnd: number }).hwnd).toBe(0xabcd);
    win.findAllWindows.mockReset();
    // Direct-cb dispatch bypasses zod defaults, so the defaulted fields are
    // passed explicitly — exactly what the SDK would hand the handler.
    const r = await input('click', { host: 'rdpbox', x: 10, y: 20, button: 'left', doubleClick: false });
    expect(r.isError).toBeUndefined();
    expect(win.mouseClick).toHaveBeenCalledWith(0xabcd, 10, 20, 'left', false);
    // Recorded hwnd short-circuits the machine-wide lookup entirely.
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(text(r)).toBe('clicked left at 10,20 on window 43981');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 0xabcd, x: 10, y: 20, button: 'left', doubleClick: false });
  });

  it('passes button and doubleClick through on the class-scan path', async () => {
    win.findAllWindows.mockReturnValue([505]);
    const r = await input('click', { host: 'rdpbox', x: 1, y: 2, button: 'right', doubleClick: true });
    expect(win.mouseClick).toHaveBeenCalledWith(505, 1, 2, 'right', true);
    expect(text(r)).toBe('clicked right at 1,2 on window 505');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 505, x: 1, y: 2, button: 'right', doubleClick: true });
  });
});

describe('rdp_key characterization', () => {
  it('maps a VK name case-insensitively and sends a plain keyPress', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', key: 'enter', modifiers: [] });
    expect(win.keyPress).toHaveBeenCalledWith(606, 0x0d);
    expect(win.hotkey).not.toHaveBeenCalled();
    expect(text(r)).toBe('key enter sent to window 606');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 606, code: 0x0d, modifiers: [] });
  });

  it('sends the modifier list as a hotkey when modifiers are present', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', key: 's', modifiers: ['ctrl', 'shift'] });
    expect(win.hotkey).toHaveBeenCalledWith(606, ['ctrl', 'shift'], 0x53);
    expect(win.keyPress).not.toHaveBeenCalled();
    expect(text(r)).toBe('key s sent to window 606');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 606, code: 0x53, modifiers: ['ctrl', 'shift'] });
  });

  it('accepts a raw vk number and labels it in the text', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', vk: 42, modifiers: [] });
    expect(win.keyPress).toHaveBeenCalledWith(606, 42);
    expect(text(r)).toBe('key vk 42 sent to window 606');
    expect(sc(r)).toMatchObject({ code: 42 });
  });

  it('refuses an unknown key name with the rdp_type pointer as its hint', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', key: 'nope' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(String(sc(r).message)).toContain('unknown key name: nope.');
    expect(String(sc(r).message)).toContain('Valid names include');
    expect(sc(r).detail).toEqual({ key: 'nope' });
    expect(sc(r).hint).toBe('for printable text use the type action; the key action is for control keys and named hotkeys; vk accepts the raw virtual-key code');
    expect(win.keyPress).not.toHaveBeenCalled();
  });

  it('refuses when neither a key name nor a vk number is given', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('give key (a VK name like ENTER) or vk (a number)');
    expect(win.keyPress).not.toHaveBeenCalled();
  });
});

describe('rdp_type characterization', () => {
  it('types through WM_CHAR and reports the measured character count', async () => {
    win.findAllWindows.mockReturnValue([707]);
    const r = await input('type', { host: 'rdpbox', text: 'hello rdp' });
    expect(r.isError).toBeUndefined();
    expect(win.typeText).toHaveBeenCalledWith(707, 'hello rdp');
    expect(text(r)).toBe('typed 9 chars to window 707');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 707, text: 'hello rdp' });
  });
});
});

describe('shell_* tools (from shell-tools-characterization.test.ts)', () => {
interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

interface FakeSession {
  id: string;
  host: string;
  address: string;
  user: string;
  os: 'windows' | 'linux';
  createdAt: number;
  lastUsedAt: number;
  cwd: null;
  closed: boolean;
  cmdSeq: number;
  needsResync?: boolean;
}

interface RunResult {
  output: string;
  closed: boolean;
  timedOut: boolean;
  resynced: boolean;
}

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let sessions: Map<string, FakeSession>;
let seq: number;
let openCalls: Array<{ name: string; address: string }>;
let runCalls: Array<{ id: string; command: string; timeoutMs: number | undefined }>;
let closeCalls: string[];
let runBehavior: (id: string, command: string) => RunResult;
let openError: Error | null;

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

const FIXED_CREATED = 1_700_000_000_000;
const FIXED_USED = 1_700_000_001_000;
const FIXED_USED_ISO = new Date(FIXED_USED).toISOString();

const DEFAULT_RUN: RunResult = { output: 'hi\n[exit 0]', closed: false, timedOut: false, resynced: false };

// Registration + seeding hoisted (see file_* domain note); the session-state
// resets stay per-test — the stub closures read all of it live.
beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-shellchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    openShell: async (h: { name: string; ssh: { user: string }; os: string }, address: string) => {
      openCalls.push({ name: h.name, address });
      if (openError) throw openError;
      const id = `sh-${++seq}`;
      const s: FakeSession = {
        id,
        host: h.name,
        address,
        user: h.ssh.user,
        os: h.os === 'windows' ? 'windows' : 'linux',
        createdAt: FIXED_CREATED,
        lastUsedAt: FIXED_USED,
        cwd: null,
        closed: false,
        cmdSeq: 0,
      };
      sessions.set(id, s);
      return s;
    },
    getSession: (id: string) => sessions.get(id),
    runInShell: async (id: string, command: string, timeoutMs?: number) => {
      runCalls.push({ id, command, timeoutMs });
      const s = sessions.get(id);
      if (!s) throw new ControlError('SESSION_GONE', `No such shell session: ${id}`);
      if (s.closed) throw new ControlError('SESSION_GONE', `Shell session ${id} closed`);
      return runBehavior(id, command);
    },
    listSessions: () => [...sessions.values()].map((s) => ({ ...s })),
    closeShell: async (id: string) => {
      closeCalls.push(id);
      const s = sessions.get(id);
      if (!s || s.closed) return false;
      // Faithful to the real closeShell: the session leaves the map entirely.
      sessions.delete(id);
      return true;
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'shbox', address: '192.0.2.81', os: 'linux', user: 'opuser'  } });
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'noosbox', address: '192.0.2.82'  } });
});

afterAll(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  sessions = new Map();
  seq = 0;
  openCalls = [];
  runCalls = [];
  closeCalls = [];
  runBehavior = () => DEFAULT_RUN;
  openError = null;
});

const openSession = async (): Promise<string> => {
  const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'shbox' } });
  expect(r.isError).toBeUndefined();
  return String(sc(r).id);
};

describe('shell_open characterization', () => {
  it('open returns the session facts verbatim', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'shbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({ id: 'sh-1', host: 'shbox', address: '192.0.2.81', user: 'opuser' });
    expect(text(r)).toBe('shell session sh-1 open on shbox');
    expect(openCalls).toEqual([{ name: 'shbox', address: '192.0.2.81' }]);
  });

  it('refuses a host with no recorded OS before opening anything', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'noosbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
    expect(text(r)).toContain('has no recorded OS');
    expect(text(r)).toContain('must not guess the shell dialect');
    expect(openCalls, 'the OS gate must precede the open').toHaveLength(0);
  });

  it('reports an auth failure honestly (AUTH_FAILED), not as a session', async () => {
    openError = new ControlError('AUTH_FAILED', 'permission denied (publickey)');
    const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'shbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('AUTH_FAILED');
    expect(text(r)).toContain('permission denied (publickey)');
    expect(sessions.size, 'a failed open must not leave a phantom session').toBe(0);
  });
});

describe('shell_run characterization', () => {
  it('a clean run passes output through with resynced:false', async () => {
    const id = await openSession();
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'echo hi', timeoutMs: 5000 } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('hi\n[exit 0]');
    expect(sc(r)).toEqual({ id: 'sh-1', closed: false, output: 'hi\n[exit 0]', resynced: false });
    expect(runCalls).toEqual([{ id: 'sh-1', command: 'echo hi', timeoutMs: 5000 }]);
  });

  it('an unknown id refuses with SESSION_GONE before any remote call', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id: 'sh-z', command: 'x' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('SESSION_GONE');
    expect(text(r)).toContain("No such shell session: sh-z (list them with the shell tool's list action)");
    expect(runCalls).toHaveLength(0);
  });

  it('the safety gate runs before the session: stop-sshd is refused, override passes through', async () => {
    const id = await openSession();
    const refused = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'systemctl stop sshd' } });
    expect(refused.isError).toBe(true);
    expect(sc(refused).code).toBe('TRANSPORT_SEVERED_RISK');
    expect(text(refused)).toContain('stops the sshd that carries the current transport');
    expect(sc(refused).detail).toEqual({ tool: 'shell', host: 'shbox', command: 'systemctl stop sshd' });
    expect(runCalls, 'the gate must precede runInShell').toHaveLength(0);
    const overridden = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'systemctl stop sshd', override: 'sever-transport' } });
    expect(overridden.isError).toBeUndefined();
    expect(runCalls).toHaveLength(1);
  });

  it('TIMEOUT keeps the session: KEPT wording, honest payload, hint, and no close', async () => {
    const id = await openSession();
    runBehavior = () => ({ output: 'partial output', closed: false, timedOut: true, resynced: false });
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'sleep 99', timeoutMs: 100 } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('TIMEOUT');
    expect(sc(r).detail).toEqual({ id: 'sh-1', closed: false, timedOut: true });
    expect(text(r)).toContain('did not complete before the timeout');
    expect(text(r)).toContain("this command's output/exit cannot be attributed");
    // The lead-named artifact, verbatim (retargeted off the dead tool name):
    expect(text(r)).toContain('The session is KEPT — the next run interrupts the stuck command and resynchronises (cwd/env preserved).');
    expect(text(r)).toContain('Last output:');
    expect(text(r)).toContain('partial output');
    expect(String(sc(r).hint)).toContain('retry the run on the same id to recover it');
    expect(closeCalls, 'the registry must not close the session on timeout').toHaveLength(0);
    expect(sessions.get('sh-1')?.closed).toBe(false);
  });

  it('a resynced run prefixes the recovery note and reports resynced:true', async () => {
    const id = await openSession();
    runBehavior = () => ({ output: 'after resync\n[exit 0]', closed: false, timedOut: false, resynced: true });
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'pwd' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('[session resynchronised after a previous timeout; cwd/env preserved]\nafter resync\n[exit 0]');
    expect(sc(r)).toMatchObject({ resynced: true, output: 'after resync\n[exit 0]' });
  });

  it('a session that dies mid-call surfaces the transport SESSION_GONE', async () => {
    const id = await openSession();
    // Models the race the real transport hits: the session exists at lookup but
    // its channel closed before the command was written.
    sessions.get(id)!.closed = true;
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'x' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('SESSION_GONE');
    expect(text(r)).toContain('Shell session sh-1 closed');
  });
});

describe('shell_list characterization', () => {
  it('an empty list is honest about being empty', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'list' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('no shell sessions are open');
    expect(sc(r)).toEqual({ sessions: [] });
  });

  it('needsResync surfaces as [recoverable-after-timeout], with the last-used time', async () => {
    sessions.set('sh-a', {
      id: 'sh-a', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux',
      createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 3,
    });
    sessions.set('sh-b', {
      id: 'sh-b', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux',
      createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 4,
      needsResync: true,
    });
    const r = await tools.get('shell')!.cb({ args: { action: 'list' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      `sh-a shbox open last-used=${FIXED_USED_ISO}\n` +
      `sh-b shbox open [recoverable-after-timeout] last-used=${FIXED_USED_ISO}`,
    );
    expect(sc(r)).toEqual({
      sessions: [
        { id: 'sh-a', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux', createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 3 },
        { id: 'sh-b', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux', createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 4, needsResync: true },
      ],
    });
  });
});

describe('shell_close characterization', () => {
  it('close frees the session and says so; the id then lists as gone', async () => {
    const id = await openSession();
    const r = await tools.get('shell')!.cb({ args: { action: 'close', id } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('closed sh-1');
    expect(sc(r)).toEqual({ id: 'sh-1', closed: true });
    expect(closeCalls).toEqual(['sh-1']);
    const after = await tools.get('shell')!.cb({ args: { action: 'list' } });
    expect(text(after)).toBe('no shell sessions are open');
  });

  it('an unknown or already-closed id is SESSION_GONE', async () => {
    const r1 = await tools.get('shell')!.cb({ args: { action: 'close', id: 'sh-none' } });
    expect(r1.isError).toBe(true);
    expect(sc(r1).code).toBe('SESSION_GONE');
    expect(text(r1)).toContain('Shell session sh-none is not open (already closed or never existed)');
    const id = await openSession();
    await tools.get('shell')!.cb({ args: { action: 'close', id } });
    const r2 = await tools.get('shell')!.cb({ args: { action: 'close', id } });
    expect(r2.isError).toBe(true);
    expect(sc(r2).code).toBe('SESSION_GONE');
  });
});
});

describe('win tool (unit 3: win_events_query + win_maintenance + win_security merged; from win-tools-characterization.test.ts)', () => {
interface Captured {
  description: string;
  inputSchema?: unknown;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let respond: (script: string) => Promise<ExecResult>;
const seenScripts: string[] = [];
// The transport stub's 4th arg carries { timeoutMs }; the merged win tool
// resolves a per-action default in its body, so the RESOLVED value is pinned
// here (what actually reaches the transport), not in the schema.
const seenTimeouts: (number | undefined)[] = [];

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

const result = (over: Partial<ExecResult> = {}): ExecResult => ({
  stdout: '',
  stderr: '',
  code: 0,
  signal: null,
  truncated: false,
  timedOut: false,
  durationMs: 1,
  ...over,
});

// The remote "session": whoami /groups answering the High mandatory label so
// privilege strings are deterministic ('elevated-high-integrity'), everything
// else empty-success unless a test overrides `respond`.
const PRIV_HIGH = 'GROUP INFORMATION\n\nS-1-16-12288 High mandatory label\n';
const defaultRespond = async (script: string): Promise<ExecResult> =>
  script.includes('whoami /groups') ? result({ stdout: PRIV_HIGH }) : result();

// Registration + seeding hoisted (see file_* domain note); seenScripts/respond
// stay per-test — the stub reads them live.
beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-winchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string; inputSchema?: unknown }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, inputSchema: def.inputSchema, cb });
    },
  };
  const sshStub = {
    exec: async (_h: unknown, _addr: string, cmd: string, opts?: { timeoutMs?: number }) => {
      const m = /-EncodedCommand\s+([A-Za-z0-9+/=]+)/.exec(cmd);
      const script = m ? Buffer.from(m[1], 'base64').toString('utf16le') : cmd;
      seenScripts.push(script);
      seenTimeouts.push(opts?.timeoutMs);
      return respond(script);
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'winbox', address: '192.0.2.77', os: 'windows'  } });
  await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'linbox', address: '192.0.2.78', os: 'linux'  } });
});

afterAll(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  seenScripts.length = 0;
  seenTimeouts.length = 0;
  respond = defaultRespond;
});

describe('win_firewall characterization', () => {
  it('status reports the measured profiles verbatim', async () => {
    respond = async (script) =>
      script.includes('DefaultInboundAction')
        ? result({ stdout: '[{"Name":"Domain","Enabled":true,"DefaultInboundAction":"Block"},{"Name":"Private","Enabled":false}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'status_firewall', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      profiles: [
        { Name: 'Domain', Enabled: true, DefaultInboundAction: 'Block' },
        { Name: 'Private', Enabled: false },
      ],
    });
    expect(text(r)).toContain('win status_firewall winbox: ');
  });

  it('set_profile reports the measured read-back with privilege', async () => {
    respond = async (script) =>
      script.includes('Set-NetFirewallProfile')
        ? result({ stdout: '[{"Name":"Private","Enabled":false}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'set_profile', host: 'winbox', name: 'Private', enabled: false } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      action: 'set_profile',
      privilege: 'elevated-high-integrity',
      result: [{ Name: 'Private', Enabled: false }],
      readBack: '[{"Name":"Private","Enabled":false}]',
    });
    expect(text(r)).toContain('read-back: [{"Name":"Private","Enabled":false}]');
  });

  it('add_allow_rule reports the read-back rule', async () => {
    respond = async (script) =>
      script.includes('New-NetFirewallRule')
        ? result({ stdout: '[{"DisplayName":"allow-8443","Enabled":true,"Direction":"Inbound","Action":"Allow"}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'add_allow_rule', host: 'winbox', ruleName: 'allow-8443', port: 8443 } });
    expect(r.isError).toBeUndefined();
    expect(sc(r).action).toBe('add_allow_rule');
    expect(sc(r).result).toEqual([{ DisplayName: 'allow-8443', Enabled: true, Direction: 'Inbound', Action: 'Allow' }]);
  });

  it('remove_rule with the rule still present is REMOTE_ERROR, not success', async () => {
    respond = async (script) =>
      script.includes('Remove-NetFirewallRule') ? result({ stdout: 'STILL_PRESENT' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'remove_rule', host: 'winbox', ruleName: 'old-rule' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('REMOTE_ERROR');
    expect(sc(r).detail).toEqual({
      host: 'winbox',
      action: 'remove_rule',
      removed: false,
      privilege: 'elevated-high-integrity',
    });
    expect(text(r)).toContain('still present after Remove-NetFirewallRule');
  });

  it('remove_rule verified absent is a success, not a silent one', async () => {
    respond = async (script) =>
      script.includes('Remove-NetFirewallRule') ? result({ stdout: 'REMOVED' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'remove_rule', host: 'winbox', ruleName: 'old-rule' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      action: 'remove_rule',
      removed: true,
      privilege: 'elevated-high-integrity',
    });
    expect(text(r)).toContain('removed (verified absent)');
  });

  it('missing per-action arguments refuse with BAD_ARGS before any remote call', async () => {
    const a = await tools.get('win')!.cb({ args: { action: 'set_profile', host: 'winbox' } });
    expect(sc(a).code).toBe('BAD_ARGS');
    expect(text(a)).toContain('set_profile needs name and enabled');
    const b = await tools.get('win')!.cb({ args: { action: 'add_allow_rule', host: 'winbox', ruleName: 'x' } });
    expect(sc(b).code).toBe('BAD_ARGS');
    expect(text(b)).toContain('add_allow_rule needs ruleName and port');
    const c = await tools.get('win')!.cb({ args: { action: 'remove_rule', host: 'winbox' } });
    expect(sc(c).code).toBe('BAD_ARGS');
    expect(text(c)).toContain('remove_rule needs ruleName');
    expect(seenScripts, 'argument refusals must not reach the host').toHaveLength(0);
  });
});

describe('win_defender characterization', () => {
  it('status reports the snapshot verbatim', async () => {
    respond = async (script) =>
      script.includes('DisableRealtimeMonitoring')
        ? result({ stdout: '{"RealTimeProtectionEnabled":true,"AVSignatureVersion":"1.401.23.0","QuickScanOverdue":false}' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'status_defender', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      status: { RealTimeProtectionEnabled: true, AVSignatureVersion: '1.401.23.0', QuickScanOverdue: false },
    });
  });

  it('realtime_set with a contradicting read-back says DID NOT MATCH', async () => {
    respond = async (script) =>
      script.includes('Set-MpPreference') ? result({ stdout: 'True' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'realtime_set', host: 'winbox', on: false } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ desired: false, actual: true, matched: false, readBack: 'True' });
    expect(text(r)).toContain('(DID NOT MATCH)');
  });

  it('realtime_set with an EMPTY read-back is matched:null — never coerced to false', async () => {
    respond = async (script) =>
      script.includes('Set-MpPreference') ? result({ stdout: '' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'realtime_set', host: 'winbox', on: true } });
    expect(r.isError).toBeUndefined();
    expect(sc(r).actual).toBeNull();
    expect(sc(r).matched).toBeNull(); // null = nothing was read; false would claim "read and did not match"
    expect(text(r)).toContain('the protection state is NOT verified');
  });

  it('realtime_set with a non-boolean read-back is matched:null too', async () => {
    respond = async (script) =>
      script.includes('Set-MpPreference') ? result({ stdout: 'maybe' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'realtime_set', host: 'winbox', on: false } });
    expect(sc(r).actual).toBeNull();
    expect(sc(r).matched).toBeNull();
  });

  it('realtime_set without on refuses rather than guessing a direction', async () => {
    const r = await tools.get('win')!.cb({ args: { action: 'realtime_set', host: 'winbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(text(r)).toContain('refusing to guess');
    expect(seenScripts, 'the refusal must precede any remote call').toHaveLength(0);
  });

  it('signature_update reports the measured version', async () => {
    respond = async (script) =>
      script.includes('Update-MpSignature') ? result({ stdout: '1.401.23.0' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'signature_update', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'signature_update', signatureVersion: '1.401.23.0' });
    expect(text(r)).toContain('new AV signature: 1.401.23.0');
  });
});

describe('win_update characterization', () => {
  it('status reports pending count, usoclient availability, and titles', async () => {
    respond = async (script) =>
      script.includes('Microsoft.Update.Session')
        ? result({ stdout: '{"PendingCount":2,"Usoclient":true,"Top":["KB1","KB2"]}' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'status_update', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({ host: 'winbox', pendingCount: 2, usoclient: true, top: ['KB1', 'KB2'] });
    expect(text(r)).toContain('2 pending update(s); usoclient=true');
  });

  it('status surfaces a COM failure as REMOTE_ERROR with the usoclient fact', async () => {
    respond = async (script) =>
      script.includes('Microsoft.Update.Session')
        ? result({ stdout: '{"error":"COM boom","Usoclient":true}' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'status_update', host: 'winbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('REMOTE_ERROR');
    expect(text(r)).toContain('win status_update: COM boom');
    expect(sc(r).detail).toMatchObject({ usoclient: true });
  });

  it('a trigger reports invocation WITHOUT verification (usoclient is asynchronous)', async () => {
    respond = async (script) =>
      script.includes('usoclient StartScan') ? result({ stdout: 'USO_EXIT=0\n' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'scan', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'scan', usoclientExit: '0', invoked: true, verified: false });
    expect(sc(r).verified).toBe(false); // artifact 1: never a verified success
    expect(text(r)).toContain('NOT verified');
    expect(text(r)).toContain('confirm with win status_update');
  });

  it('a trigger without a completion marker is unconfirmed, not success', async () => {
    respond = async (script) =>
      script.includes('usoclient StartDownload') ? result({ stdout: 'some unrelated output' }) : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'download', host: 'winbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('REMOTE_ERROR');
    expect(text(r)).toContain('no completion marker');
    expect(text(r)).toContain('trigger is unconfirmed');
  });
});

describe('win_service characterization', () => {
  it('status reports the count breakdown and the single-service detail line', async () => {
    respond = async (script) =>
      script.includes('Select-Object Name,DisplayName')
        ? result({ stdout: '[{"Name":"W32Time","DisplayName":"Windows Time","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'status_service', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      action: 'status_service',
      count: 1,
      services: [{ Name: 'W32Time', DisplayName: 'Windows Time', Status: 'Running', StartType: 'Auto' }],
    });
    expect(text(r)).toContain('1 service(s) — running=1 stopped=0');
    expect(text(r)).toContain('W32Time "Windows Time" — Running (StartType=Auto)');
  });

  it('start confirms only on a matching read-back', async () => {
    respond = async (script) =>
      script.includes('Start-Service -InputObject')
        ? result({ stdout: '[{"Name":"lanrelaysvc","DisplayName":"LAN Relay","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'start', host: 'winbox', service: 'lanrelaysvc' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'start', service: 'lanrelaysvc', desired: 'Running', actual: 'Running', matched: true });
    expect(text(r)).toContain('(confirmed)');
  });

  it('stop with a mismatching read-back says DID NOT MATCH', async () => {
    respond = async (script) =>
      script.includes('Stop-Service -InputObject')
        ? result({ stdout: '[{"Name":"lanrelaysvc","DisplayName":"LAN Relay","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'stop', host: 'winbox', service: 'lanrelaysvc' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'stop', desired: 'Stopped', actual: 'Running', matched: false });
    expect(text(r)).toContain('(DID NOT MATCH — verify)');
  });

  it('restart claims NO match: no desired, no matched keys (artifact 2)', async () => {
    respond = async (script) =>
      script.includes('Restart-Service -InputObject')
        ? result({ stdout: '[{"Name":"lanrelaysvc","DisplayName":"LAN Relay","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win')!.cb({ args: { action: 'restart', host: 'winbox', service: 'lanrelaysvc' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'restart', service: 'lanrelaysvc', actual: 'Running' });
    expect(sc(r)).not.toHaveProperty('desired');
    expect(sc(r)).not.toHaveProperty('matched');
    expect(text(r)).toContain('no match is claimed for restart');
  });

  it('any operation on any of the five control-path services is refused BEFORE anything runs — per service, not per verb', async () => {
    // Ruling (b): the refusal stays and the docs were corrected to match it —
    // a control-path service is refused outright, start included. Pinned across
    // all five SELF_SEVER_SERVICES names and all three mutating verbs. (The
    // pre-merge docs claimed start was allowed; that claim is what was wrong.)
    for (const service of ['sshd', 'ssh-agent', 'termservice', 'terminalservices', 'winrm']) {
      seenScripts.length = 0;
      for (const action of ['start', 'stop', 'restart'] as const) {
        const r = await tools.get('win')!.cb({ args: { action, host: 'winbox', service } });
        expect(r.isError).toBe(true);
        expect(sc(r).code).toBe('TRANSPORT_SEVERED_RISK');
        expect(text(r)).toContain(`refuses to ${action} "${service}"`);
      }
      expect(seenScripts, 'the refusal must precede every remote call, probe included').toHaveLength(0);
    }
  });

  it('start/stop/restart without a service name refuse with BAD_ARGS', async () => {
    const r = await tools.get('win')!.cb({ args: { action: 'stop', host: 'winbox' } });
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(text(r)).toContain('needs a service name');
    expect(seenScripts).toHaveLength(0);
  });
});

describe('windows-only gate', () => {
  it('refuses a non-Windows host with CAPABILITY_UNAVAILABLE before any call', async () => {
    const r = await tools.get('win')!.cb({ args: { action: 'status_firewall', host: 'linbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
    expect(text(r)).toContain('is linux');
    expect(seenScripts).toHaveLength(0);
  });
});

describe('win merged-tool timeout discipline (unit 3)', () => {
  // The absorbed tools did NOT share one timeoutMs default: update actions
  // ran at 60000, service/firewall/defender/events at 30000. The merge keeps
  // timeoutMs optional at schema level and resolves the per-action default in
  // each member body — these pins measure the RESOLVED value at the transport
  // stub, not the schema. seenTimeouts[0] is the action's own command: after
  // it, a privileged action runs the privilege probe (which carries
  // runChecked's own default, not the action's), so the LAST entry is not the
  // one that pins the action default.
  it('update actions keep the absorbed 60000ms default — install included', async () => {
    await tools.get('win')!.cb({ args: { action: 'status_update', host: 'winbox' } });
    expect(seenTimeouts[0]).toBe(60000);
    seenTimeouts.length = 0;
    await tools.get('win')!.cb({ args: { action: 'install', host: 'winbox' } });
    expect(seenTimeouts[0]).toBe(60000);
  });

  it('service actions keep the absorbed 30000ms default', async () => {
    await tools.get('win')!.cb({ args: { action: 'status_service', host: 'winbox' } });
    expect(seenTimeouts[0]).toBe(30000);
    seenTimeouts.length = 0;
    await tools.get('win')!.cb({ args: { action: 'start', host: 'winbox', service: 'lanrelaysvc' } });
    expect(seenTimeouts[0]).toBe(30000);
  });

  it('firewall/defender actions keep the absorbed 30000ms default', async () => {
    await tools.get('win')!.cb({ args: { action: 'status_firewall', host: 'winbox' } });
    expect(seenTimeouts[0]).toBe(30000);
    seenTimeouts.length = 0;
    await tools.get('win')!.cb({ args: { action: 'status_defender', host: 'winbox' } });
    expect(seenTimeouts[0]).toBe(30000);
  });

  it('the events action defaults to 30000ms', async () => {
    // Raw-cb discipline: no zod parsing, so the events fields are explicit
    // (exactly what the schema defaults would have produced).
    await tools.get('win')!.cb({ args: { action: 'events', host: 'winbox', logName: 'System', levels: [1, 2, 3], count: 20 } });
    expect(seenTimeouts[0]).toBe(30000);
  });

  it('an explicit timeoutMs overrides the per-action default', async () => {
    await tools.get('win')!.cb({ args: { action: 'install', host: 'winbox', timeoutMs: 5000 } });
    expect(seenTimeouts[0]).toBe(5000);
    seenTimeouts.length = 0;
    await tools.get('win')!.cb({ args: { action: 'status_service', host: 'winbox', timeoutMs: 7500 } });
    expect(seenTimeouts[0]).toBe(7500);
  });
});

describe('win merged-tool schema (unit 3)', () => {
  const WIN_ACTIONS = [
    'events',
    'status_firewall', 'set_profile', 'add_allow_rule', 'remove_rule',
    'status_defender', 'realtime_set', 'signature_update',
    'status_update', 'scan', 'download', 'install',
    'status_service', 'start', 'stop', 'restart',
  ];
  // Same unwrap the contract test uses: zod v4 keeps the shape on _zod.def.
  const unwrap = (s: unknown): any =>
    typeof (s as { safeParse?: unknown })?.safeParse === 'function'
      ? (s as { _zod?: { def?: { shape?: unknown } } })._zod?.def?.shape
      : s;
  const memberOptions = (): any[] => {
    const args = unwrap(tools.get('win')!.inputSchema).args;
    return args?.options ?? args?._zod?.def?.options ?? [];
  };
  const memberFor = (action: string): any => {
    const opt = memberOptions().find((o) => o.safeParse({ action }).success);
    if (!opt) throw new Error(`win: no member accepts action '${action}'`);
    return unwrap(opt);
  };

  it('spreads the 16 actions over exactly three members, each action in exactly one', () => {
    expect(memberOptions()).toHaveLength(3);
    for (const action of WIN_ACTIONS) {
      const matches = memberOptions().filter((o) => o.safeParse({ action }).success);
      expect(matches, `action '${action}' must belong to exactly one member`).toHaveLength(1);
    }
  });

  it('timeoutMs is optional on every member and bounded 100..120000 — no schema default', () => {
    for (const action of ['events', 'status_firewall', 'install']) {
      const shape = memberFor(action);
      expect(shape.timeoutMs.parse(undefined), `${action}: timeoutMs must carry no schema default`).toBeUndefined();
      expect(shape.timeoutMs.safeParse(99).success).toBe(false);
      expect(shape.timeoutMs.safeParse(120001).success).toBe(false);
      expect(shape.timeoutMs.parse(30000)).toBe(30000);
    }
  });

  it('the events member keeps the absorbed logName/levels/count defaults and bounds', () => {
    const shape = memberFor('events');
    expect(shape.logName.parse(undefined)).toBe('System');
    expect(shape.levels.parse(undefined)).toEqual([1, 2, 3]);
    expect(shape.levels.parse([1, 3])).toEqual([1, 3]);
    expect(shape.levels.safeParse([0]).success).toBe(false);
    expect(shape.levels.safeParse([6]).success).toBe(false);
    expect(shape.count.parse(undefined)).toBe(20);
    expect(shape.count.safeParse(0).success).toBe(false);
    expect(shape.count.safeParse(201).success).toBe(false);
    expect(shape.count.parse(200)).toBe(200);
  });
});
});
