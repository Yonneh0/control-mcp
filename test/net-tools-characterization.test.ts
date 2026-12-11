// net-tools-characterization.test.ts — the net unit's contract, Unit 2 of the
// consolidation campaign.
//
// Provenance: phase A pinned arp_table/cdp_discover pre-merge (commit
// 0f4561d); the net-merge rewrite pinned net_local (arp|cdp) beside an
// untouched net_probe; THIS rewrite pins the Unit-2 merge: net_probe +
// net_local -> one `net` tool with members `probe`, `arp`, `cdp`. same
// discipline as host/power: pins retargeted, nothing weakened.
//
// Honesty clauses pinned verbatim (the lead's standing requirements):
//   - probe: timeout/error strings EXPLAIN refusals; a timeout is a measured
//     "no reply within Nms", never a silent "down" verdict. (Behavior pins
//     live in netprobe.test.ts, which stubs ping/probeTcp; this file pins the
//     member schema + the description clause.)
//   - arp empty = "the arp command yielded nothing parseable" (description) /
//     'arp table is empty' (text). cdp empty = "no neighbors were observed"
//     (description) / 'cdp interface N: 0 neighbor(s)' (text). "Nothing
//     parseable" must not drift into "nothing there".
//   - cdp's CAPABILITY_UNAVAILABLE is a LOCAL condition (raw sockets need an
//     elevated control-mcp process) — the refusal text must keep saying
//     "this is a local failure, not a target failure"; a THROWING listener
//     resolves through listenCdpGuarded to the same local refusal — pinned.
//   - timeoutMs per-member, NOT unified: probe 2000 (100..15000), cdp 15000
//     (1000..50000), arp none.
//
// Method: the netprobe.js partial mock replaces ONLY localArpTable /
// listenCdpWindows (everything else real, same pattern as netprobe.test.ts).
// No subprocesses, no sockets, no real clocks. Raw cb calls bypass zod parsing;
// schema-level assertions use the captured schema's own .parse() (zod v4 unwrap:
// the registered schema is a ZodEffects(superRefine) around z.object({
// description?, args: discriminatedUnion })).
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

const netprobe = vi.hoisted(() => ({
  localArpTable: vi.fn(),
  listenCdpWindows: vi.fn(),
}));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  return { ...orig, localArpTable: netprobe.localArpTable, listenCdpWindows: netprobe.listenCdpWindows };
});

type Tool = { description: string; inputSchema?: Record<string, any>; cb: (args: any) => Promise<any> };

let tools: Map<string, Tool>;
let dir: string;
let prevHosts: string | undefined;

const text = (r: any): string => r.content?.map((c: any) => c.text ?? '').join('\n') ?? '';
const sc = (r: any): Record<string, any> => r.structuredContent as Record<string, any>;

// zod v4 unwrap: the registered schema is a ZodEffects (superRefine) around
// z.object({ description?, args: discriminatedUnion }); each member is a
// ZodObject. Resolve a member's field shape by the action string it accepts.
const members = (toolName: string) => {
  const unwrap = (s: any): Record<string, any> =>
    typeof s?.safeParse === 'function' ? s._zod?.def?.shape : s;
  const shape = unwrap(tools.get(toolName)!.inputSchema);
  const args = shape.args as any;
  const options = (args.options ?? args._zod?.def?.options) as any[];
  const find = (action: string) => {
    const opt = options.find((o) => {
      try {
        unwrap(o).action.parse(action);
        return true;
      } catch {
        return false;
      }
    });
    if (!opt) throw new Error(`${toolName}: no member registered for action '${action}'`);
    return unwrap(opt) as Record<string, any>;
  };
  return { shape, options, find };
};

describe('net unit — Unit 2 post-merge characterization', () => {
  beforeEach(() => {
    netprobe.localArpTable.mockReset();
    netprobe.listenCdpWindows.mockReset();
    dir = mkdtempSync(join(tmpdir(), 'ctl-netchar-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: { description: string; inputSchema?: Record<string, any> }, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the net characterization');
    }) as unknown as SshTransport;
    registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  describe('inventory (post-merge)', () => {
    it('net exists and the three pre-merge names do not (no aliases, no shims)', () => {
      expect(tools.has('net')).toBe(true);
      expect(tools.has('net_probe'), 'net_probe').toBe(false);
      expect(tools.has('net_local'), 'net_local').toBe(false);
      // arp_table / cdp_discover were retired by the earlier net merge; they
      // must not sneak back in as aliases of the new members.
      expect(tools.has('arp_table'), 'arp_table').toBe(false);
      expect(tools.has('cdp_discover'), 'cdp_discover').toBe(false);
    });
  });

  describe('net — schema', () => {
    it('tops out as { description?, args } with description FIRST', () => {
      const { shape } = members('net');
      expect(Object.keys(shape).sort()).toEqual(['args', 'description']);
      expect(Object.keys(shape)[0]).toBe('description');
    });

    it('exposes exactly the three member labels: probe, arp, cdp', () => {
      const { options, find } = members('net');
      expect(options.length).toBe(3);
      // arp: no fields beyond the action discriminator.
      expect(Object.keys(find('arp')).sort()).toEqual(['action']);
      // cdp: interfaceIndex + timeoutMs, schema-identical to the old member.
      expect(Object.keys(find('cdp')).sort()).toEqual(['action', 'interfaceIndex', 'timeoutMs']);
      // probe: the old net_probe flat surface, action discriminator added.
      expect(Object.keys(find('probe')).sort()).toEqual(['action', 'address', 'mode', 'port', 'timeoutMs']);
    });

    it('probe member keeps mode/address/port/timeoutMs semantics verbatim', () => {
      const probe = members('net').find('probe');
      // mode: member-level field (NOT a discriminator), default ping, two dialects only.
      expect(probe.mode.parse(undefined)).toBe('ping');
      expect(probe.mode.parse('tcp')).toBe('tcp');
      expect(() => probe.mode.parse('udp')).toThrow();
      // address: required, non-empty.
      expect(() => probe.address.parse(undefined)).toThrow();
      expect(() => probe.address.parse('')).toThrow();
      expect(probe.address.parse('192.0.2.7')).toBe('192.0.2.7');
      // port: optional, 1..65535 (tcp requirement is handler-level BAD_ARGS).
      expect(probe.port.parse(undefined)).toBeUndefined();
      expect(() => probe.port.parse(0)).toThrow();
      expect(() => probe.port.parse(65536)).toThrow();
      // timeoutMs: default 2000, bounds 100..15000 — NOT unified with cdp's.
      expect(probe.timeoutMs.parse(undefined)).toBe(2000);
      expect(() => probe.timeoutMs.parse(99)).toThrow();
      expect(() => probe.timeoutMs.parse(15001)).toThrow();
    });

    it('cdp member keeps interfaceIndex required int 0..32 and timeoutMs default 15000 bounds 1000..50000', () => {
      const cdp = members('net').find('cdp');
      expect(() => cdp.interfaceIndex.parse(undefined)).toThrow();
      expect(cdp.interfaceIndex.parse(0)).toBe(0);
      expect(cdp.interfaceIndex.parse(32)).toBe(32);
      expect(() => cdp.interfaceIndex.parse(-1)).toThrow();
      expect(() => cdp.interfaceIndex.parse(33)).toThrow();
      expect(() => cdp.interfaceIndex.parse(1.5)).toThrow();
      expect(cdp.timeoutMs.parse(undefined)).toBe(15000);
      expect(() => cdp.timeoutMs.parse(999)).toThrow();
      expect(() => cdp.timeoutMs.parse(50001)).toThrow();
    });

    it('description carries all three former clauses verbatim plus the local-failure framing', () => {
      const d = tools.get('net')!.description;
      // probe clause (old net_probe description, verbatim body).
      expect(d).toContain('probe local network reachability, no host config needed: mode "ping" (default) pings an address and reports whether it answers; mode "tcp" opens a TCP socket to address:port and reports whether something listens there (22 = ssh, 3389 = rdp)');
      expect(d).toContain('Timeout/error strings explain refusals; port is required for mode "tcp"');
      // arp clause (old arp_table/net_local wording, verbatim).
      expect(d).toContain('read this machine ARP route cache (address to MAC) so MACs and addresses can be cross-checked; an empty table honestly means the arp command yielded nothing parseable');
      // cdp clause (old cdp_discover/net_local wording, verbatim).
      expect(d).toContain('listen with a raw-socket CDP listener on a network interface (Get-NetAdapter InterfaceIndex) for Windows CDP neighbor frames up to timeoutMs; an empty result honestly means no neighbors were observed, and a listener that cannot run fails with CAPABILITY_UNAVAILABLE');
      // The lead's framing: local condition, never a target verdict.
      expect(d).toContain('never a verdict about the target');
    });
  });

  describe('net — arp behavior', () => {
    it('empty table: the text says the table is empty and the payload keeps entries: []', async () => {
      netprobe.localArpTable.mockResolvedValue([]);
      const r = await tools.get('net')!.cb({ args: { action: 'arp' } });
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('arp table is empty');
      expect(sc(r)).toEqual({ entries: [] });
    });

    it('entries render address/mac/iface verbatim; a null mac is (no mac)', async () => {
      netprobe.localArpTable.mockResolvedValue([
        { address: '192.0.2.7', mac: 'AA:BB:CC:DD:EE:FF', iface: 'eth0', source: 'arp' },
        { address: '192.0.2.8', mac: null, source: 'arp' },
      ]);
      const r = await tools.get('net')!.cb({ args: { action: 'arp' } });
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('192.0.2.7 AA:BB:CC:DD:EE:FF on eth0\n192.0.2.8 (no mac)');
      const entries = sc(r).entries as Record<string, unknown>[];
      expect(entries).toHaveLength(2);
      expect(entries[0]).toMatchObject({ address: '192.0.2.7', mac: 'AA:BB:CC:DD:EE:FF', iface: 'eth0' });
      expect(entries[1].mac).toBeNull();
    });
  });

  describe('net — cdp behavior', () => {
    it('a listener that cannot run is a LOCAL failure, never a target verdict', async () => {
      netprobe.listenCdpWindows.mockResolvedValue(null);
      const r = await tools.get('net')!.cb({ args: { action: 'cdp', interfaceIndex: 5, timeoutMs: 15000 } });
      expect(r.isError).toBe(true);
      expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
      expect(sc(r).message).toContain('this is a local failure, not a target failure');
      expect(sc(r).message).toContain('elevated control-mcp process');
      expect(sc(r).detail).toEqual({ interfaceIndex: 5, timeoutMs: 15000 });
      expect(sc(r).hint).toContain('run control-mcp elevated');
      expect(netprobe.listenCdpWindows).toHaveBeenCalledWith(5, 15000);
    });

    it('a THROWING listener resolves through the guard to the same local-failure refusal', async () => {
      netprobe.listenCdpWindows.mockRejectedValue(new Error('spawn EACCES'));
      const r = await tools.get('net')!.cb({ args: { action: 'cdp', interfaceIndex: 2, timeoutMs: 3000 } });
      expect(r.isError).toBe(true);
      expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
      expect(sc(r).message).toContain('this is a local failure, not a target failure');
      expect(sc(r).detail).toEqual({ interfaceIndex: 2, timeoutMs: 3000 });
    });

    it('zero neighbours says none were OBSERVED, payload neighbors: []', async () => {
      netprobe.listenCdpWindows.mockResolvedValue([]);
      const r = await tools.get('net')!.cb({ args: { action: 'cdp', interfaceIndex: 5, timeoutMs: 15000 } });
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('cdp interface 5: 0 neighbor(s)');
      expect(sc(r)).toEqual({ interfaceIndex: 5, timeoutMs: 15000, neighbors: [] });
    });

    it('one neighbour passes the parsed structure through verbatim', async () => {
      const nb = { deviceId: 'switch1', portId: 'Eth1/7', address: '192.0.2.99', platform: 'IOS', raw: { device: 'switch1' } };
      netprobe.listenCdpWindows.mockResolvedValue([nb]);
      const r = await tools.get('net')!.cb({ args: { action: 'cdp', interfaceIndex: 5, timeoutMs: 15000 } });
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('cdp interface 5: 1 neighbor(s)');
      expect(sc(r).neighbors).toEqual([nb]);
    });
  });
});