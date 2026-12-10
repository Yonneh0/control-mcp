import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport, ExecResult } from '../src/transports/ssh.js';

// MON-3: a watched-but-unprimed host must not drain as "quiet". An empty
// result from a host whose baseline poll was unusable means "nothing can be
// queued yet" - the opposite of "nothing happened". Reaching an unprimed
// state at all also exercises the runtime-registration path: the host is
// created with host_remember AFTER the pipeline (and its monitor) exists, so
// monitor_start must accept it rather than refusing a host the monitor's
// startup host-map snapshot never saw.

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

function execResult(over: Partial<ExecResult> = {}): ExecResult {
  return {
    stdout: '',
    stderr: '',
    code: 0,
    signal: null,
    truncated: false,
    timedOut: false,
    durationMs: 1,
    ...over,
  };
}

let dir: string | undefined;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let execImpl: (command: string) => ExecResult;

const text = (r: Awaited<ReturnType<Captured['cb']>>): string => r.content?.map((c) => c.text ?? '').join('\n') ?? '';

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-monprimed-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  execImpl = () => execResult();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async (_host: unknown, _address: string, command: string) => execImpl(command),
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  if (dir) rmSync(dir, { recursive: true, force: true });
});

describe('monitor_events primed reporting (MON-3)', () => {
  it('starts watching a host registered at runtime (not just config-seeded ones)', async () => {
    await tools.get('host_remember')!.cb({ name: 'lin', address: '192.0.2.50', os: 'linux' });
    execImpl = () => execResult({ code: null, timedOut: true }); // unusable baseline
    const start = await tools.get('monitor_start')!.cb({ host: 'lin' });
    expect(start.isError).toBeUndefined();
    expect(text(start)).toMatch(/watching/);
  });

  it('reports an unprimed host as unprimed, never as merely quiet', async () => {
    await tools.get('host_remember')!.cb({ name: 'lin', address: '192.0.2.51', os: 'linux' });
    execImpl = () => execResult({ code: null, timedOut: true }); // baseline poll times out
    const start = await tools.get('monitor_start')!.cb({ host: 'lin' });
    expect(start.isError).toBeUndefined();
    const drain = await tools.get('monitor_events')!.cb({ host: 'lin' });
    // The old wording read as "quiet since the last drain"; the new one must
    // say the host is watched but not yet primed, and that this is NOT quiet.
    expect(text(drain)).toMatch(/NOT YET PRIMED/i);
    expect(text(drain)).toMatch(/re-baselines/i);
    expect(text(drain)).not.toMatch(/no new events from lin since the last drain/);
    expect(drain.structuredContent?.primed).toBe(false);
    expect(drain.structuredContent?.count).toBe(0);
  });

  it('still reports a primed quiet host as quiet, with primed: true', async () => {
    await tools.get('host_remember')!.cb({ name: 'lin', address: '192.0.2.52', os: 'linux' });
    execImpl = () => execResult({ code: 0, stdout: '' }); // usable empty baseline
    const start = await tools.get('monitor_start')!.cb({ host: 'lin' });
    expect(start.isError).toBeUndefined();
    const drain = await tools.get('monitor_events')!.cb({ host: 'lin' });
    expect(text(drain)).toContain('no new events from lin since the last drain');
    expect(text(drain)).not.toMatch(/NOT YET PRIMED/i);
    expect(drain.structuredContent?.primed).toBe(true);
    expect(drain.structuredContent?.count).toBe(0);
  });

  it('the all-hosts drain names unprimed hosts instead of reading as all-quiet', async () => {
    await tools.get('host_remember')!.cb({ name: 'lin', address: '192.0.2.53', os: 'linux' });
    execImpl = () => execResult({ code: null, timedOut: true });
    const start = await tools.get('monitor_start')!.cb({ host: 'lin' });
    expect(start.isError).toBeUndefined();
    const drain = await tools.get('monitor_events')!.cb({});
    expect(text(drain)).toMatch(/not yet primed/i);
    expect(text(drain)).toContain('lin');
  });
});