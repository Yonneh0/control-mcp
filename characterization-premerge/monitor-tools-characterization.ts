// monitor-tools-characterization.test.ts — PRE-MERGE form: pins the registry's
// monitor surface (monitor_start / monitor_stop / monitor_list / monitor_events)
// BEFORE the four merge into one action tool. Same model as the win/shell/file/
// rdp lanes: the SSH seam is faked (poll commands answered from a fixture
// queue), EventMonitor itself runs for real, and everything registry-level is
// pinned — every text line, payload key, refusal, and the honesty surfaces the
// lead requires preserved verbatim through the merge:
//   * monitor_events' DUAL shape (per-host branch with the MON-3 unprimed
//     wording, all-hosts branch with primeNote/dropNote),
//   * dropped (500-deep queue cap), noop (already-watching), restartFailed
//     (partial failure on the intervalMs path) — a merge that reported a
//     partial restart as clean would be exactly the fabrication this repo
//     exists to prevent,
//   * getter discipline, pinned as BEHAVIOR not comment: a restart replaces
//     the live monitor via p.setEvents, so every action must reach p.events
//     inside its callback; the last test proves the replacement is what the
//     registerTools dispose closure reaches, and that post-restart actions
//     act on the live monitor.
// Post-merge adaptation re-dispatches through tools.get('monitor') with
// { args: { action: ... } }; test titles are kept identical across both legs
// (the shell precedent). Registry-level coverage before this unit existed
// only for the MON-3 primed wording (test/monitor.test.ts); the start/stop/
// list surfaces and the restart path were unpinned.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { EventMonitor, describeEventSinkPolicy } from '../src/transports/monitor.js';
import type { ExecResult, SshTransport } from '../src/transports/ssh.js';
import type { ControlConfig } from '../src/config/schema.js';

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
  await tools.get('host_remember')!.cb({ name: 'linbox', address: '192.0.2.91', os: 'linux', user: 'op' });
  await tools.get('host_remember')!.cb({ name: 'evbox2', address: '192.0.2.92', os: 'windows', user: 'op' });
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
    const r = await tools.get('monitor_start')!.cb({ host: 'evbox' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      `monitor evbox: watching every 30000ms; the first poll only baselines existing records, so only events after now are reported. Drain with monitor_events. ${describeEventSinkPolicy()}`,
    );
    expect(sc(r)).toEqual({ host: 'evbox', intervalMs: 30000 });
    expect(execCalls).toHaveLength(1);
    expect(execCalls[0].startsWith('powershell -NoProfile -EncodedCommand ')).toBe(true);
  });

  it('re-starting without intervalMs on a watched host is a no-op with no new baseline', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_start')!.cb({ host: 'evbox' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('monitor evbox: already watching every 30000ms (no-op; no new baseline). Drain with monitor_events.');
    expect(sc(r)).toEqual({ host: 'evbox', intervalMs: 30000, noop: true });
    // The no-op path runs no poll: still exactly the one baseline from before.
    expect(execCalls).toHaveLength(1);
  });

  it('passing intervalMs re-creates the monitor and says baselines reset and queued events dropped', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_start')!.cb({ host: 'evbox', intervalMs: 5000 });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      `monitor evbox: monitor re-created at every 5000ms (all watched-host baselines reset; previously queued events dropped). Drain with monitor_events. ${describeEventSinkPolicy()}`,
    );
    expect(sc(r)).toEqual({ host: 'evbox', intervalMs: 5000, restartFailed: [] });
    // Old baseline + new baseline on the replacement monitor.
    expect(execCalls).toHaveLength(2);
  });

  it('the re-creation re-watches the other watched hosts and names them', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    await tools.get('monitor_start')!.cb({ host: 'linbox' });
    const r = await tools.get('monitor_start')!.cb({ host: 'evbox', intervalMs: 5000 });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('Re-watched other hosts: linbox.');
    expect(sc(r)).toMatchObject({ intervalMs: 5000, restartFailed: [] });
    // evbox baseline, linbox baseline, then subject-first re-attach: evbox, linbox.
    expect(execCalls).toHaveLength(4);
  });

  it('a failed re-creation names the failed host instead of reporting a clean restart', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    execQueue.push({ code: 1, stdout: '', stderr: 'query refused' });
    const r = await tools.get('monitor_start')!.cb({ host: 'evbox', intervalMs: 5000 });
    // The tool reports the partial failure; it does not throw.
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('RESTART FAILED for: evbox: No system log source on "evbox": query refused');
    expect(sc(r)).toMatchObject({ restartFailed: ['evbox: No system log source on "evbox": query refused'] });
    // Honest end state: the old monitor is gone and nothing is watched now.
    const l = await tools.get('monitor_list')!.cb({});
    expect(text(l)).toBe('no hosts are being watched');
  });

  it('a refused baseline at fresh start surfaces CAPABILITY_UNAVAILABLE, not a fake watch', async () => {
    execQueue.push({ code: 1, stdout: '', stderr: 'no journal here' });
    const r = await tools.get('monitor_start')!.cb({ host: 'evbox' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
    expect(String(sc(r).message)).toContain('No system log source on "evbox": no journal here');
    expect(sc(r).hint).toBeTruthy();
  });
});

describe('monitor_stop characterization', () => {
  it('stops a watched host and says queued events were dropped', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_stop')!.cb({ host: 'evbox' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('monitor evbox: stopped (any queued undrained events were dropped)');
    expect(sc(r)).toEqual({ host: 'evbox' });
  });

  it('refuses to stop a host that is not watched, with the watched list in the refusal', async () => {
    const r = await tools.get('monitor_stop')!.cb({ host: 'evbox2' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('host "evbox2" is not being watched; nothing to stop. monitor_list shows which hosts are watched.');
    expect(sc(r).detail).toEqual({ host: 'evbox2', watched: [] });
    expect(sc(r).hint).toBeTruthy();
  });
});

describe('monitor_list characterization', () => {
  it('empty monitor lists nothing', async () => {
    const r = await tools.get('monitor_list')!.cb({});
    expect(text(r)).toBe('no hosts are being watched');
    expect(sc(r)).toEqual({ watched: [] });
  });

  it('a primed watch is listed as primed', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_list')!.cb({});
    expect(text(r)).toBe('evbox (primed)');
    expect(sc(r)).toEqual({ watched: [{ name: 'evbox', primed: true }] });
  });

  it('an unusable baseline leaves the watch listed as unprimed re-baselining', async () => {
    execQueue.push({ code: null, stdout: '', timedOut: true });
    const start = await tools.get('monitor_start')!.cb({ host: 'evbox' });
    // A timed-out baseline is NOT a failure to start: the watch stays up, unprimed.
    expect(start.isError).toBeUndefined();
    const r = await tools.get('monitor_list')!.cb({});
    expect(text(r)).toBe('evbox (unprimed - re-baselining)');
    expect(sc(r)).toEqual({ watched: [{ name: 'evbox', primed: false }] });
  });
});

describe('monitor_events characterization', () => {
  it('draining with nothing watched refuses instead of reading as no events', async () => {
    const r = await tools.get('monitor_events')!.cb({});
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('no hosts are being watched, so there are no events to drain; run monitor_start first.');
    expect(sc(r).detail).toEqual({ watched: [] });
    expect(sc(r).hint).toBeTruthy();
  });

  it('an all-hosts drain of a primed quiet host says exactly that', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_events')!.cb({});
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('no new events since the last drain');
    expect(sc(r)).toEqual({ count: 0, dropped: 0, events: [], watched: [{ name: 'evbox', primed: true }] });
  });

  it('an all-hosts drain names unprimed hosts instead of reading as all-quiet', async () => {
    execQueue.push({ code: null, stdout: '', timedOut: true });
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_events')!.cb({});
    expect(text(r)).toContain('no new events since the last drain');
    expect(text(r)).toContain('NOTE: not yet primed (re-baselining; no events can be queued until a usable poll): evbox');
  });

  it('a per-host drain of an unwatched host refuses and shows what IS watched', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_events')!.cb({ host: 'evbox2' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(
      'host "evbox2" is not being watched (watched: evbox); an empty drain here does not mean "no events", it means this host is not monitored.',
    );
    expect(sc(r).detail).toEqual({ host: 'evbox2', watched: [{ name: 'evbox', primed: true }] });
    expect(sc(r).hint).toBeTruthy();
  });

  it('a per-host drain of a primed quiet host says quiet', async () => {
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_events')!.cb({ host: 'evbox' });
    expect(text(r)).toBe('no new events from evbox since the last drain');
    expect(sc(r)).toEqual({ count: 0, dropped: 0, primed: true, events: [] });
  });

  it('a per-host drain of an unprimed host says NOT YET PRIMED verbatim', async () => {
    execQueue.push({ code: null, stdout: '', timedOut: true });
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    const r = await tools.get('monitor_events')!.cb({ host: 'evbox' });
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
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    // The second (scheduled) poll brings the new RecordId; the baseline itself
    // emitted nothing.
    await vi.advanceTimersByTimeAsync(30000);
    const r = await tools.get('monitor_events')!.cb({ host: 'evbox' });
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
    const again = await tools.get('monitor_events')!.cb({ host: 'evbox' });
    expect(text(again)).toBe('no new events from evbox since the last drain');
  });
});

describe('monitor getter discipline', () => {
  it('a restart replaces the live monitor and dispose reaches the replacement, not the orphan', async () => {
    const disposeSpy = vi.spyOn(EventMonitor.prototype, 'dispose');
    await tools.get('monitor_start')!.cb({ host: 'evbox' });
    await tools.get('monitor_start')!.cb({ host: 'evbox', intervalMs: 5000 });
    // The intervalMs path disposed the original monitor exactly once...
    expect(disposeSpy).toHaveBeenCalledTimes(1);
    const orphan = disposeSpy.mock.instances[0];
    // ...and actions AFTER the restart must reach the LIVE monitor, not the
    // orphan: stopping still works, which it would not against the dead one.
    const stop = await tools.get('monitor_stop')!.cb({ host: 'evbox' });
    expect(text(stop)).toBe('monitor evbox: stopped (any queued undrained events were dropped)');
    // The registerTools dispose closure reaches the REPLACEMENT monitor.
    await dispose!();
    expect(disposeSpy).toHaveBeenCalledTimes(2);
    const replacement = disposeSpy.mock.instances[1];
    expect(replacement).not.toBe(orphan);
    disposeSpy.mockRestore();
  });
});