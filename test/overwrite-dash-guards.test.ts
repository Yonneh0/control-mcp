// D6 refusal guards, pinned as tests:
//  * F5 - rdp_screenshot / adb_screencap / adb_pull must refuse an existing
//    local destination unless overwrite:true (file_download's contract), and
//    the refusal must leave the existing bytes untouched.
//  * F6 - net_probe and host_remember must reject a leading-dash address as
//    BAD_ARGS before anything spawns or stores it.
// Pattern follows test/net-probe-shape.test.ts: a fake MCP server captures
// registerTool(name, {description, inputSchema}, cb) so handlers are invoked
// directly. netprobe's ping/probeTcp are mocked - no packet is sent.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { HostStore } from '../src/hosts/store.js';
import type { SshTransport } from '../src/transports/ssh.js';

const netprobe = vi.hoisted(() => ({ ping: vi.fn(), probeTcp: vi.fn() }));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  return { ...orig, ping: netprobe.ping, probeTcp: netprobe.probeTcp };
});

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

describe('D6 refusal guards', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

  beforeEach(() => {
    netprobe.ping.mockReset();
    netprobe.probeTcp.mockReset();
    dir = mkdtempSync(join(tmpdir(), 'ctl-d6-guards-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    const hostsPath = join(dir, 'hosts.json');
    process.env.CONTROL_MCP_HOSTS_PATH = hostsPath;
    // A registered host so rdp_screenshot's requireHost passes and the test
    // exercises the overwrite guard, not host resolution.
    new HostStore(hostsPath).upsert({ name: 'testbox', address: '192.0.2.10' });
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: any, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the guard test');
    }) as unknown as SshTransport;
    registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  const overwriteCases: Array<{ tool: string; args: Record<string, any>; pathArg: string }> = [
    { tool: 'rdp_screenshot', args: { host: 'testbox', outputPath: '' }, pathArg: 'outputPath' },
    { tool: 'adb_screencap', args: { serial: 'EMU', outputPath: '' }, pathArg: 'outputPath' },
    { tool: 'adb_pull', args: { serial: 'EMU', remotePath: '/sdcard/x', localPath: '' }, pathArg: 'localPath' },
  ];
  for (const c of overwriteCases) {
    it(`${c.tool} refuses an existing destination with BAD_ARGS and leaves the bytes untouched`, async () => {
      const target = join(dir, 'target.bin');
      writeFileSync(target, 'PRE-EXISTING');
      const res = await tools.get(c.tool)!.cb({ ...c.args, [c.pathArg]: target });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(res.structuredContent.message).toContain('overwrite:true');
      expect(res.structuredContent.detail?.[c.pathArg]).toBe(target);
      expect(res.structuredContent.hint, 'the refusal carries an actionable hint').toBeTruthy();
      expect(readFileSync(target, 'utf8')).toBe('PRE-EXISTING');
    });

    it(`${c.tool} exposes overwrite as an optional boolean in the schema`, () => {
      const shape = tools.get(c.tool)!.inputSchema;
      expect(shape.overwrite.parse(undefined)).toBeUndefined();
      expect(shape.overwrite.parse(true)).toBe(true);
      expect(() => shape.overwrite.parse('yes')).toThrow();
    });
  }

  describe('F6 leading-dash addresses', () => {
    it('net_probe refuses a leading-dash address before probing (tcp)', async () => {
      const res = await tools.get('net_probe')!.cb({ mode: 'tcp', address: '-raw', port: 22 });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(netprobe.probeTcp).not.toHaveBeenCalled();
    });

    it('net_probe refuses a leading-dash address before probing (ping)', async () => {
      const res = await tools.get('net_probe')!.cb({ mode: 'ping', address: '-n' });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(netprobe.ping).not.toHaveBeenCalled();
    });

    it('host_remember refuses a leading-dash address and stores nothing', async () => {
      const res = await tools.get('host_remember')!.cb({ name: 'dashbox', address: '-flag' });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      const after = new HostStore(join(dir, 'hosts.json'));
      expect(after.get('dashbox')).toBeUndefined();
    });
  });
});