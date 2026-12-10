import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

// Tool-level proof that the operator classification (description + usage) reaches
// the surfaces an assistant reads before it acts. registerTools is driven against a
// fake server that captures callbacks, with the host store pointed at a temp file;
// the ssh stub throws if anything dials, which also proves host_list stays offline.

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
  dir = mkdtempSync(join(tmpdir(), 'ctl-class-'));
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
      throw new Error('stub ssh must not be called by host_list/host_remember');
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

describe('host classification through the tools', () => {
  it('host_remember stores the description and usage and echoes both', async () => {
    const r = await tools.get('host_remember')!.cb({
      name: 'devbox',
      address: '192.0.2.30',
      os: 'linux',
      description: 'Development Linux Server (Vulkan)',
      usage: 'development',
    });
    expect(text(r)).toContain('Development Linux Server (Vulkan)');
    expect(text(r)).toContain('usage=development');
    expect(r.structuredContent?.classification).toEqual({ usage: 'development', explicit: true });
  });

  it('lists the classification, and marks the assumed default instead of hiding it', async () => {
    await tools.get('host_remember')!.cb({ name: 'devbox', address: '192.0.2.30', usage: 'development', description: 'Development Linux Inference Server (CUDA)' });
    await tools.get('host_remember')!.cb({ name: 'mystery', address: '192.0.2.31' });
    const r = await tools.get('host_list')!.cb({});
    const out = text(r);
    expect(out).toMatch(/devbox .*usage=development "Development Linux Inference Server \(CUDA\)"/);
    // The unclassified box reads as production AND is flagged as never classified.
    expect(out).toMatch(/mystery .*usage=production\*/);
    expect(out).toMatch(/usage UNSET for: mystery/);
    expect(r.structuredContent?.usageUndeclared).toEqual(['mystery']);
  });

  it('keeps the classification through an unrelated update', async () => {
    await tools.get('host_remember')!.cb({ name: 'laptop', address: '192.0.2.32', description: 'Development Windows Test Workstation', usage: 'development' });
    const r = await tools.get('host_remember')!.cb({ name: 'laptop', mac: 'AA-BB-CC-DD-EE-FF' });
    expect(text(r)).toContain('usage=development');
    expect(text(r)).toContain('Development Windows Test Workstation');
  });

  it('refuses a usage outside the vocabulary instead of storing a false classification', async () => {
    // Direct-cb note: this bypasses the SDK zod layer on purpose — it is the
    // handler's own guard that decides what can be STORED, and a half-classified
    // box is more dangerous than an unclassified one.
    const r = await tools.get('host_remember')!.cb({ name: 'oops', address: '192.0.2.33', usage: 'prod-ish' });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/usage must be one of production, development, workstation/);
    expect(r.structuredContent?.hint).toContain('does not guess');
    expect(text(await tools.get('host_list')!.cb({}))).toContain('no hosts known yet');
  });

  it('refuses an over-cap description instead of silently truncating the operator’s words', async () => {
    const r = await tools.get('host_remember')!.cb({ name: 'long', address: '192.0.2.34', description: 'x'.repeat(300) });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/at most 240 characters \(got 300\)/);
    expect(text(await tools.get('host_list')!.cb({}))).toContain('no hosts known yet');
  });
});
