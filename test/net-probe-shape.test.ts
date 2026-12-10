// ===========================================================================
// Shape-lock for the local network-probe tool — cycle-4 UNIT B merge.
//
// `net_ping` and `net_probe_tcp` were merged into a single `net_probe`
// (mode: 'ping' | 'tcp'). History of this file:
//   * PRE-MERGE it pinned the old surface (net_ping / net_probe_tcp: schemas,
//     structured payloads, reply texts) and passed 5/5 on the old registry.
//   * It was then rewritten to this net_probe contract and run ONCE against
//     the OLD registry to prove it fails there (fail-before), before the merge.
//   * POST-MERGE it must pass on the new registry (pass-after), including the
//     registered-name assertions proving net_ping / net_probe_tcp are genuinely
//     gone — no aliases, no shims.
//
// The transport functions ping/probeTcp are stubbed via vi.mock — no ICMP, no
// sockets, nothing touches the network. The fake MCP server captures each
// registerTool(name, {description, inputSchema}, cb) so schemas and handlers
// can be introspected and invoked directly.
// ===========================================================================
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

const netprobe = vi.hoisted(() => ({
  ping: vi.fn(),
  probeTcp: vi.fn(),
}));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  return { ...orig, ping: netprobe.ping, probeTcp: netprobe.probeTcp };
});

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

describe('net_probe merged-tool shape', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

  beforeEach(() => {
    netprobe.ping.mockReset();
    netprobe.probeTcp.mockReset();
    dir = mkdtempSync(join(tmpdir(), 'ctl-netprobe-shape-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: any, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the shape test');
    }) as unknown as SshTransport;
    registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  it('registers net_probe and NOT the pre-merge names (no aliases, no shims)', () => {
    expect(tools.has('net_probe')).toBe(true);
    // Registered-name assertions: the old surface must be genuinely gone.
    expect(tools.has('net_ping')).toBe(false);
    expect(tools.has('net_probe_tcp')).toBe(false);
    expect(tools.get('net_probe')!.description).toContain('ping');
    expect(tools.get('net_probe')!.description).toContain('tcp');
  });

  it('pins the merged input schema: mode/address/port/timeoutMs', () => {
    const shape = tools.get('net_probe')!.inputSchema;
    expect(Object.keys(shape).sort()).toEqual(['address', 'mode', 'port', 'timeoutMs']);

    // mode defaults to 'ping'; only the two known actions are accepted.
    expect(shape.mode.parse(undefined)).toBe('ping');
    expect(shape.mode.parse('ping')).toBe('ping');
    expect(shape.mode.parse('tcp')).toBe('tcp');
    expect(() => shape.mode.parse('udp')).toThrow();

    // address: required, non-empty (unchanged from both old tools).
    expect(shape.address.parse('192.0.2.7')).toBe('192.0.2.7');
    expect(() => shape.address.parse('')).toThrow();

    // port: optional in the schema (ping needs none); range rules unchanged
    // from net_probe_tcp. Requiring it for tcp is a handler-level BAD_ARGS.
    expect(shape.port.parse(undefined)).toBeUndefined();
    expect(shape.port.parse(22)).toBe(22);
    expect(() => shape.port.parse(0)).toThrow();
    expect(() => shape.port.parse(65536)).toThrow();
    expect(() => shape.port.parse(1.5)).toThrow();

    // timeoutMs: same bounds/default as both old tools.
    expect(shape.timeoutMs.parse(undefined)).toBe(2000);
    expect(() => shape.timeoutMs.parse(99)).toThrow();
    expect(() => shape.timeoutMs.parse(15001)).toThrow();
  });

  it('mode=ping returns the old net_ping payload and text verbatim', async () => {
    netprobe.ping.mockResolvedValue(true);
    const res = await tools.get('net_probe')!.cb({ mode: 'ping', address: '192.0.2.7', timeoutMs: 2000 });
    expect(netprobe.ping).toHaveBeenCalledWith('192.0.2.7', 2000);
    expect(res.structuredContent).toEqual({ mode: 'ping', address: '192.0.2.7', reachable: true, timeoutMs: 2000 });
    expect(res.content[0].text).toBe('ping 192.0.2.7: reachable');
  });

  it('mode=ping no-reply keeps the old timeout text and payload', async () => {
    netprobe.ping.mockResolvedValue(false);
    const res = await tools.get('net_probe')!.cb({ mode: 'ping', address: '192.0.2.7', timeoutMs: 1500 });
    expect(res.structuredContent).toEqual({ mode: 'ping', address: '192.0.2.7', reachable: false, timeoutMs: 1500 });
    expect(res.content[0].text).toBe('ping 192.0.2.7: no reply within 1500ms');
  });

  it('mode=tcp returns the old net_probe_tcp payload and text verbatim', async () => {
    netprobe.probeTcp.mockResolvedValue({ open: false, error: 'ECONNREFUSED' });
    const res = await tools.get('net_probe')!.cb({ mode: 'tcp', address: '192.0.2.7', port: 22, timeoutMs: 2000 });
    expect(netprobe.probeTcp).toHaveBeenCalledWith('192.0.2.7', 22, 2000);
    expect(res.structuredContent).toEqual({ mode: 'tcp', address: '192.0.2.7', port: 22, open: false, error: 'ECONNREFUSED' });
    expect(res.content[0].text).toBe('tcp 192.0.2.7:22: closed (ECONNREFUSED)');
  });

  it('mode=tcp open case keeps the old open text (no error suffix)', async () => {
    netprobe.probeTcp.mockResolvedValue({ open: true });
    const res = await tools.get('net_probe')!.cb({ mode: 'tcp', address: '192.0.2.7', port: 3389, timeoutMs: 2000 });
    expect(res.structuredContent).toEqual({ mode: 'tcp', address: '192.0.2.7', port: 3389, open: true, error: undefined });
    expect(res.content[0].text).toBe('tcp 192.0.2.7:3389: open');
  });

  it('mode=tcp without port refuses with BAD_ARGS named after the tcp action', async () => {
    const res = await tools.get('net_probe')!.cb({ mode: 'tcp', address: '192.0.2.7', timeoutMs: 2000 });
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('BAD_ARGS');
    // The refusal must name the action that failed (tcp) and the missing arg.
    expect(res.structuredContent.message).toContain('tcp');
    expect(res.structuredContent.message).toContain('port');
    // Nothing was probed.
    expect(netprobe.probeTcp).not.toHaveBeenCalled();
    expect(netprobe.ping).not.toHaveBeenCalled();
  });
});