import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

// STORE-1r at the tool boundary: an address change must drop the observed
// facts measured at the old address AND say so in the result. The store-level
// drop alone would leave the operator with a silently thinner entry; the tool
// result is where host_remember callers look.

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

let dir: string | undefined;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;

const text = (r: Awaited<ReturnType<Captured['cb']>>): string => r.content?.map((c) => c.text ?? '').join('\n') ?? '';

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-addrchg-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async () => {
      throw new Error('stub ssh must not be called by host_remember/host_list');
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('host_remember address change (STORE-1r)', () => {
  it('drops observed facts from the old address and reports the drop in the result', async () => {
    await tools
      .get('host_remember')!
      .cb({ name: 'box', address: '192.0.2.10', mac: 'AA:BB:CC:DD:EE:FF', hostname: 'old-box', lanIp: '192.0.2.10' });
    const r = await tools.get('host_remember')!.cb({ name: 'box', address: '192.0.2.11' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toMatch(/address changed 192\.0\.2\.10 -> 192\.0\.2\.11/);
    expect(text(r)).toMatch(/dropped/);
    expect(text(r)).toMatch(/hostname, lanIp, mac/);
    expect(r.structuredContent?.droppedObservedFacts).toEqual(['hostname', 'lanIp', 'mac']);
    // The dropped facts are gone from the registry surface too, not just the result.
    const list = await tools.get('host_list')!.cb({});
    const hosts = list.structuredContent?.hosts as Array<Record<string, unknown>> | undefined;
    expect(hosts?.[0]?.mac).toBeNull();
    expect(hosts?.[0]?.hostname).toBeNull();
    expect(hosts?.[0]?.lanIp).toBeNull();
  });

  it('keeps observed facts on an update that does not change the address', async () => {
    await tools.get('host_remember')!.cb({ name: 'box', address: '192.0.2.10', mac: 'AA:BB:CC:DD:EE:FF' });
    const r = await tools.get('host_remember')!.cb({ name: 'box', description: 'still here' });
    expect(text(r)).not.toMatch(/address changed/);
    expect(r.structuredContent?.droppedObservedFacts).toEqual([]);
    const list = await tools.get('host_list')!.cb({});
    const hosts = list.structuredContent?.hosts as Array<Record<string, unknown>> | undefined;
    expect(hosts?.[0]?.mac).toBe('AA:BB:CC:DD:EE:FF');
  });

  it('reports an address change even when no observed facts existed to drop', async () => {
    await tools.get('host_remember')!.cb({ name: 'box', address: '192.0.2.10' });
    const r = await tools.get('host_remember')!.cb({ name: 'box', address: '192.0.2.11' });
    expect(text(r)).toMatch(/address changed 192\.0\.2\.10 -> 192\.0\.2\.11/);
    expect(r.structuredContent?.droppedObservedFacts).toEqual([]);
  });
});