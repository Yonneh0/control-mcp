// power-tools-characterization.test.ts — power/WoL tool surface characterization.
//
// HISTORY: written BEFORE the power_cycle + host_power -> power merge (lead
// ruling: one action enum shutdown|reboot|cycle; uniform confirm:"yes" with an
// action-specific hint on every refusal; timeoutMs stays per-member; the
// phantom-cycle bug gets a regression test). At the pre-merge HEAD it pinned
// all four tools (wol_wake, power_status, power_cycle, host_power): 16 green,
// 1 red — the phantom-cycle regression, which asserts the post-fix behavior
// and therefore failed on the old registry (the old power_cycle returned the
// "started" success text for a self-targeted cycle and left a phantom entry
// in power_status). After the merge, the cycle/power pins below were
// retargeted to the unified `power` tool; every pinned behavior survived the
// move, and the wol_wake / power_status pins were carried over unchanged at
// the time.
//
// SECOND MERGE (campaign unit 1): wol_wake and power_status folded into `power`
// as actions `wake` and `status` — 30 -> 28 tools. confirm:"yes" stayed exactly
// where it was (the destructive three only; wake and status are ungated — a
// magic packet is not destructive and a status read is not an action). The pins
// below were retargeted to the merged surface, not weakened: every wake/status
// behavior assertion (shape, defaults, silence wording, empty-means-empty,
// unknown-id refusal, phantom-cycle regression) still exists against the new
// call shape.
//
// No test here touches the network or a real clock: cycle starts are pinned
// under fake timers without advancing them (registration is synchronous; the
// state machine's timers never fire), and every refusal path is checked
// before any I/O would occur.
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

const MAC = 'AA-BB-CC-DD-EE-FF';

describe('power/WoL tool surfaces (characterization)', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;
  let dispose: (() => void) | undefined;

  beforeEach(() => {
    vi.useFakeTimers();
    dir = mkdtempSync(join(tmpdir(), 'ctl-powerchar-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: any, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the power characterization');
    }) as unknown as SshTransport;
    dispose = registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    dispose?.();
    vi.useRealTimers();
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  const seed = (name: string, address: string, over: Record<string, unknown> = {}) =>
    tools.get('host_registry')!.cb({ args: { action: 'remember',  name, address, os: 'linux', ...over  } });

  // The merged tool's schema is { description?, args: discriminatedUnion }.
  // zod v4 unwrap: the registered schema is a ZodEffects (superRefine) around
  // z.object({ description?, args }); each union member is a ZodObject.
  // Resolve a member's field shape by the action string it accepts.
  const powerMembers = () => {
    const unwrap = (s: any): Record<string, any> =>
      typeof s?.safeParse === 'function' ? s._zod?.def?.shape : s;
    const shape = unwrap(tools.get('power')!.inputSchema);
    expect(Object.keys(shape).sort()).toEqual(['args', 'description']);
    const args = shape.args as any;
    const options = (args.options ?? args._zod?.def?.options) as any[];
    expect(options.length).toBe(4);
    const find = (action: string) => {
      const opt = options.find((o) => {
        try {
          unwrap(o).action.parse(action);
          return true;
        } catch {
          return false;
        }
      });
      if (!opt) throw new Error(`no member registered for action '${action}'`);
      return unwrap(opt) as Record<string, any>;
    };
    return { find };
  };

  // ---------------------------------------------------------------- wake --
  it('the wake member pins its shape and the send-is-not-evidence honesty text', () => {
    const { find } = powerMembers();
    const wake = find('wake');
    expect(Object.keys(wake).sort()).toEqual(['action', 'address', 'broadcast', 'mac', 'observeMs', 'port', 'probeIntervalMs']);
    expect(wake.observeMs.parse(undefined)).toBe(180000);
    expect(() => wake.observeMs.parse(14999)).toThrow();
    expect(wake.probeIntervalMs.parse(undefined)).toBe(5000);
    expect(() => wake.mac.parse(undefined)).toThrow();
    expect(() => wake.mac.parse('')).toThrow();
    expect(() => wake.port.parse(65536)).toThrow();
    const desc = tools.get('power')!.description;
    expect(desc).toContain('NOT evidence');
    expect(desc).toContain('sends NOTHING');
  });

  it('wake refuses a malformed MAC before any packet leaves (no confirm gate)', async () => {
    const res = await tools.get('power')!.cb({ args: { action: 'wake', mac: 'nope' } });
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('BAD_ARGS');
    expect(res.structuredContent.message).toContain('Invalid MAC');
  });

  // ---------------------------------------------------------------- status --
  it('the status member pins its shape and the silence honesty text', () => {
    const { find } = powerMembers();
    const status = find('status');
    expect(Object.keys(status).sort()).toEqual(['action', 'id']);
    const desc = tools.get('power')!.description;
    expect(desc).toContain('Silence is reported as silence, never as "off"');
    expect(desc).toContain('Poll-based, never push');
  });

  it('status on an empty server reports nothing tracked, honestly (no confirm gate)', async () => {
    const res = await tools.get('power')!.cb({ args: { action: 'status' } });
    expect(res.isError).toBeUndefined();
    expect(res.content[0].text).toContain('nothing tracked');
    expect(res.structuredContent.cycles).toEqual([]);
    expect(res.structuredContent.watches).toEqual([]);
  });

  it('status refuses an unknown id and points at the list form', async () => {
    const res = await tools.get('power')!.cb({ args: { action: 'status', id: 'nope' } });
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('BAD_ARGS');
    expect(res.structuredContent.message).toContain('nope');
    expect(res.structuredContent.hint).toContain('power (action "status") with no id');
  });

  // -------------------------------------------------------------- power --
  it('power is the only power tool registered: no aliases, no shims', () => {
    expect(tools.has('power')).toBe(true);
    expect(tools.has('wol_wake')).toBe(false);
    expect(tools.has('power_status')).toBe(false);
    expect(tools.has('power_cycle')).toBe(false);
    expect(tools.has('host_power')).toBe(false);
    expect(tools.has('host_reboot')).toBe(false);
    expect(tools.has('host_shutdown')).toBe(false);
  });

  it('the untracked member (shutdown/reboot) pins its fields and timeoutMs window', () => {
    const { find } = powerMembers();
    const untracked = find('reboot'); // same member as shutdown
    expect(Object.keys(untracked).sort()).toEqual(['action', 'confirm', 'host', 'timeoutMs']);
    expect(untracked.action.parse('shutdown')).toBe('shutdown');
    expect(untracked.action.parse('reboot')).toBe('reboot');
    expect(() => untracked.action.parse('cycle')).toThrow();
    expect(() => untracked.action.parse('restart')).toThrow();
    expect(() => untracked.action.parse(undefined)).toThrow();
    expect(untracked.timeoutMs.parse(undefined)).toBe(15000);
    expect(() => untracked.timeoutMs.parse(30001)).toThrow();
    expect(() => untracked.timeoutMs.parse(99)).toThrow();
    expect(() => untracked.confirm.parse('no')).toThrow();
    expect(untracked.confirm.parse('yes')).toBe('yes');
    // cycle lives in the OTHER member — the untracked actions must not reach it.
    expect(() => find('cycle').action.parse('reboot')).toThrow();
  });

  it('the cycle member pins its fields, defaults, and the per-member timeoutMs ruling', () => {
    const { find } = powerMembers();
    const cycle = find('cycle');
    expect(Object.keys(cycle).sort()).toEqual([
      'action', 'confirm', 'force', 'host', 'mac', 'mode', 'offWindowMs', 'onWindowMs', 'probeIntervalMs', 'wake',
    ]);
    expect(cycle.action.parse('cycle')).toBe('cycle');
    expect(cycle.mode.parse(undefined)).toBe('shutdown');
    expect(cycle.mode.parse('reboot')).toBe('reboot');
    expect(() => cycle.mode.parse('halt')).toThrow();
    expect(cycle.wake.parse(undefined)).toBe(true);
    expect(cycle.force.parse(undefined)).toBe(true);
    expect(cycle.offWindowMs.parse(undefined)).toBe(120000);
    expect(cycle.onWindowMs.parse(undefined)).toBe(300000);
    expect(cycle.probeIntervalMs.parse(undefined)).toBe(5000);
    expect(cycle.confirm.parse('yes')).toBe('yes');
    expect(() => cycle.confirm.parse('no')).toThrow();
    // Ruling: timeoutMs stays per-member — the cycle member has none (it keeps
    // its internal 30000); the untracked member keeps 15000/30000 (pinned above).
    expect('timeoutMs' in cycle).toBe(false);
  });

  it('the power tool description pins the silence-is-not-power-state honesty', () => {
    const desc = tools.get('power')!.description;
    expect(desc).toContain('NOT power state');
    expect(desc).toContain('never off / on');
    expect(desc).toContain('equally consistent with powered off, asleep, wedged mid-shutdown, or off-network');
    expect(desc).toContain('confirm:"yes"');
  });

  it('power refuses without confirm for every action, with an action-specific hint', async () => {
    for (const action of ['shutdown', 'reboot', 'cycle']) {
      const res = await tools.get('power')!.cb({ args: { action } });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(res.structuredContent.message).toContain('confirm:"yes"');
      expect(res.structuredContent.message).toContain(action);
      // The merge's fix: every refusal carries its own hint. Before the merge
      // the fire-and-forget refusal fell back to the generic BAD_ARGS table
      // entry ("arguments were rejected before any remote action ran...").
      expect(res.structuredContent.hint).toContain('confirm:"yes"');
      expect(res.structuredContent.detail.action).toBe(action);
      // "before touching the store": the refusal names no host, registers none.
      expect(res.structuredContent.detail.host).toBeNull();
    }
    const status = await tools.get('power')!.cb({ args: { action: 'status' } });
    expect(status.structuredContent.cycles).toEqual([]);
  });

  it('power cycle refuses a second cycle for the same host while one is running', async () => {
    await seed('dupbox', '192.0.2.21');
    const call = { args: { action: 'cycle', host: 'dupbox', confirm: 'yes', wake: false } };
    const first = await tools.get('power')!.cb(call);
    expect(first.isError).toBeUndefined();
    expect(first.content[0].text).toContain('started');
    const second = await tools.get('power')!.cb(call);
    expect(second.isError).toBeUndefined();
    expect(second.structuredContent.duplicate).toBe(true);
    expect(second.content[0].text).toContain('NOT RE-ISSUED');
    expect(second.structuredContent.hint).toBe('power (action "status") dupbox');
  });

  it('power cycle returns the ignored-mac notice when mac arrives with wake=false', async () => {
    await seed('macbox', '192.0.2.22');
    const res = await tools.get('power')!.cb({ args: { action: 'cycle', host: 'macbox', confirm: 'yes', wake: false, mac: MAC } });
    expect(res.isError).toBeUndefined();
    expect(res.structuredContent.ignored).toBe('mac');
    expect(res.content[0].text).toContain('MAC is ignored');
    // The early return registers nothing.
    const status = await tools.get('power')!.cb({ args: { action: 'status' } });
    expect(status.structuredContent.cycles).toEqual([]);
  });

  it('power cycle refuses wake=true with no known MAC and names the fix', async () => {
    await seed('nomacbox', '192.0.2.23');
    // Explicit wake:true — the fake server calls the callback with raw args,
    // so zod's .default(true) does not apply here (it applies in the SDK path).
    const res = await tools.get('power')!.cb({ args: { action: 'cycle', host: 'nomacbox', confirm: 'yes', wake: true } });
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('BAD_ARGS');
    expect(res.structuredContent.message).toContain('no MAC is known');
    expect(res.structuredContent.hint).toContain('host_registry');
  });

  it('the started text carries the production caution exactly when the host is production', async () => {
    await seed('prodbox', '192.0.2.31', { usage: 'production' });
    await seed('devbox', '192.0.2.32', { usage: 'development' });
    await seed('unclassified', '192.0.2.33');
    const call = (host: string) => ({ args: { action: 'cycle', host, confirm: 'yes', wake: false } });
    const prod = await tools.get('power')!.cb(call('prodbox'));
    expect(prod.isError).toBeUndefined();
    expect(prod.content[0].text).toContain('CAUTION');
    expect(prod.content[0].text).toContain('production');
    const dev = await tools.get('power')!.cb(call('devbox'));
    expect(dev.isError).toBeUndefined();
    expect(dev.content[0].text).not.toContain('CAUTION');
    // Unclassified hosts are treated as production everywhere (host_registry's
    // own contract), so the caution must appear — flagged as never-classified.
    const unc = await tools.get('power')!.cb(call('unclassified'));
    expect(unc.isError).toBeUndefined();
    expect(unc.content[0].text).toContain('CAUTION');
    expect(unc.content[0].text).toContain('never classified');
  });

  it('power refuses a self-targeted host (untracked action) and registers nothing', async () => {
    await seed('selfhp', '127.0.0.1');
    const res = await tools.get('power')!.cb({ args: { action: 'shutdown', host: 'selfhp', confirm: 'yes' } });
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('TRANSPORT_SEVERED_RISK');
    expect(res.structuredContent.message).toContain('localhost/loopback');
    const status = await tools.get('power')!.cb({ args: { action: 'status' } });
    expect(status.structuredContent.cycles).toEqual([]);
  });

  // ---------------------------------------------- phantom-cycle regression --
  it('REGRESSION (phantom cycle): a self-targeted cycle is refused at the boundary and leaves nothing tracked', async () => {
    await seed('phantom', '127.0.0.1');
    const res = await tools.get('power')!.cb({ args: { action: 'cycle', host: 'phantom', confirm: 'yes', wake: false } });
    // FAIL-BEFORE (recorded at the pre-merge HEAD, old tool name): the
    // loopback guard lived inside power(), which the cycle only reached
    // asynchronously from issue() — by then powerops.start() had ALREADY
    // registered the cycle, so the call returned the "started" success text
    // and the status readback listed a cycle that could never run. That is the
    // honesty break: the status readback promises no phantoms while a refused call
    // leaves one. PASS-AFTER: the self-check hoisted to the tool boundary
    // refuses before anything is registered, for all three actions.
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('TRANSPORT_SEVERED_RISK');
    const status = await tools.get('power')!.cb({ args: { action: 'status' } });
    expect(status.structuredContent.cycles).toEqual([]);
  });
});