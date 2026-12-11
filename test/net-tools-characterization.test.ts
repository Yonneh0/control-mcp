// net-tools-characterization.test.ts — the net unit's pre-merge contract.
//
// Provenance: the pre-merge surface (arp_table and cdp_discover as separate
// tools, plus net_probe which this unit must NOT touch) was characterized and
// run against the old registry here. After the merge (arp_table + cdp_discover
// -> net_local; net_probe untouched) this file is rewritten to pin the
// post-merge contract — the same two-phase discipline as
// host-tools-characterization.test.ts.
//
// Honesty clauses pinned verbatim (the lead's standing requirements):
//   * cdp's CAPABILITY_UNAVAILABLE is a LOCAL condition (raw sockets need an
//     elevated control-mcp process) — the refusal text must keep saying
//     "this is a local failure, not a target failure"; it must never read as
//     a verdict about the target.
//   * empty means empty, both ways: an empty ARP table is "the arp command
//     yielded nothing parseable" (description) / 'arp table is empty' (text);
//     no CDP neighbours is "no neighbors were observed" (description) /
//     'cdp interface N: 0 neighbor(s)' (text). "Nothing parseable" must not
//     drift into "nothing there".
//
// The netprobe.js partial mock replaces localArpTable / listenCdpWindows only
// (same pattern as netprobe.test.ts); everything else in the module — the arp
// parsers, ping/probeTcp, the CDP types — stays real. No subprocess, no
// sockets, no real clocks besides vitest's own.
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

const text = (r: any): string => r.content?.map((c: any) => c.text ?? '').join('\n') ?? '';
const sc = (r: any): Record<string, any> => r.structuredContent as Record<string, any>;

describe('net unit — pre-merge characterization', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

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

  describe('inventory', () => {
    it('the two local-probe tools exist pre-merge; net_local does not exist yet', () => {
      expect(tools.has('arp_table')).toBe(true);
      expect(tools.has('cdp_discover')).toBe(true);
      expect(tools.has('net_local')).toBe(false);
    });
  });

  describe('arp_table — pre-merge surface', () => {
    it('registers without an inputSchema (no arguments)', () => {
      expect(tools.get('arp_table')!.inputSchema).toBeUndefined();
    });

    it('description is verbatim, carrying the nothing-parseable clause', () => {
      expect(tools.get('arp_table')!.description).toBe(
        'Read this machine ARP route cache (address to MAC) so MACs and addresses can be cross-checked; an empty table honestly means the arp command yielded nothing parseable.',
      );
    });

    it('empty table: the text says the table is empty and the payload keeps entries: []', async () => {
      netprobe.localArpTable.mockResolvedValue([]);
      const r = await tools.get('arp_table')!.cb({});
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('arp table is empty');
      expect(sc(r)).toEqual({ entries: [] });
    });

    it('entries render address/mac/iface verbatim; a null mac is (no mac)', async () => {
      netprobe.localArpTable.mockResolvedValue([
        { address: '192.0.2.7', mac: 'AA:BB:CC:DD:EE:FF', iface: 'eth0', source: 'arp' },
        { address: '192.0.2.8', mac: null, source: 'arp' },
      ]);
      const r = await tools.get('arp_table')!.cb({});
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('192.0.2.7 AA:BB:CC:DD:EE:FF on eth0\n192.0.2.8 (no mac)');
      const entries = sc(r).entries as Record<string, unknown>[];
      expect(entries).toHaveLength(2);
      expect(entries[0]).toMatchObject({ address: '192.0.2.7', mac: 'AA:BB:CC:DD:EE:FF', iface: 'eth0' });
      expect(entries[1].mac).toBeNull();
    });
  });

  describe('cdp_discover — pre-merge surface', () => {
    it('schema: interfaceIndex required int 0..32; timeoutMs defaults 15000, bounds 1000..50000', () => {
      const shape = tools.get('cdp_discover')!.inputSchema!;
      expect(Object.keys(shape).sort()).toEqual(['interfaceIndex', 'timeoutMs']);
      expect(() => shape.interfaceIndex.parse(undefined)).toThrow();
      expect(shape.interfaceIndex.parse(0)).toBe(0);
      expect(shape.interfaceIndex.parse(32)).toBe(32);
      expect(() => shape.interfaceIndex.parse(-1)).toThrow();
      expect(() => shape.interfaceIndex.parse(33)).toThrow();
      expect(() => shape.interfaceIndex.parse(1.5)).toThrow();
      expect(shape.timeoutMs.parse(undefined)).toBe(15000);
      expect(() => shape.timeoutMs.parse(999)).toThrow();
      expect(() => shape.timeoutMs.parse(50001)).toThrow();
    });

    it('description is verbatim, carrying both honesty clauses', () => {
      expect(tools.get('cdp_discover')!.description).toBe(
        'Listen with a raw-socket CDP listener on a network interface (Get-NetAdapter InterfaceIndex) for Windows CDP neighbor frames up to timeoutMs; an empty result honestly means no neighbors were observed, and a listener that cannot run fails with CAPABILITY_UNAVAILABLE.',
      );
    });

    it('a listener that cannot run is a LOCAL failure, never a target verdict', async () => {
      netprobe.listenCdpWindows.mockResolvedValue(null);
      const r = await tools.get('cdp_discover')!.cb({ interfaceIndex: 5, timeoutMs: 15000 });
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
      const r = await tools.get('cdp_discover')!.cb({ interfaceIndex: 2, timeoutMs: 3000 });
      expect(r.isError).toBe(true);
      expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
      expect(sc(r).message).toContain('this is a local failure, not a target failure');
      expect(sc(r).detail).toEqual({ interfaceIndex: 2, timeoutMs: 3000 });
    });

    it('zero neighbours says none were OBSERVED, payload neighbors: []', async () => {
      netprobe.listenCdpWindows.mockResolvedValue([]);
      const r = await tools.get('cdp_discover')!.cb({ interfaceIndex: 5, timeoutMs: 15000 });
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('cdp interface 5: 0 neighbor(s)');
      expect(sc(r)).toEqual({ interfaceIndex: 5, timeoutMs: 15000, neighbors: [] });
    });

    it('one neighbour passes the parsed structure through verbatim', async () => {
      const nb = { deviceId: 'switch1', portId: 'Eth1/7', address: '192.0.2.99', platform: 'IOS', raw: { device: 'switch1' } };
      netprobe.listenCdpWindows.mockResolvedValue([nb]);
      const r = await tools.get('cdp_discover')!.cb({ interfaceIndex: 5, timeoutMs: 15000 });
      expect(r.isError).toBeUndefined();
      expect(text(r)).toBe('cdp interface 5: 1 neighbor(s)');
      expect(sc(r).neighbors).toEqual([nb]);
    });
  });

  describe('net_probe stays untouched by this unit', () => {
    it('still registers with the flat pre-merge schema (mode defaults to ping)', () => {
      const shape = tools.get('net_probe')!.inputSchema!;
      expect(Object.keys(shape).sort()).toEqual(['address', 'mode', 'port', 'timeoutMs']);
      expect(shape.mode.parse(undefined)).toBe('ping');
      expect(shape.timeoutMs.parse(undefined)).toBe(2000);
      expect(tools.get('net_probe')!.description).toContain('ping');
      expect(tools.get('net_probe')!.description).toContain('tcp');
    });
  });
});