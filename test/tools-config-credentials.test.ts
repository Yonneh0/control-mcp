import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';
import type { ControlConfig } from '../src/config/schema.js';

// Cycle-2 F-2: an inline config `password` is accepted by the schema and
// promised by the README, and ssh.ts consumes host.ssh.password at connect
// time (ssh.ts openConnection/probe) — but the store stays refs-only, so the
// password must be re-attached at resolve time (config-only resolution, never
// through hosts.json). These tests pin both halves of that contract: the
// transport SEEES the password, and the disk NEVER does.

const INLINE_PW = 'inline-fixture-not-a-real-secret';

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
const calls: { host: unknown; command: string }[] = [];

const CFG = {
  hosts: [
    {
      name: 'pwbox',
      address: '192.0.2.70',
      os: 'linux',
      ssh: { user: 'op', password: INLINE_PW },
      alternateAddresses: [],
      capabilities: { rdp: false },
    },
    {
      name: 'refbox',
      address: '192.0.2.71',
      os: 'linux',
      ssh: { user: 'op', passwordEnv: 'CONTROL_MCP_PW_REFBOX' },
      alternateAddresses: [],
      capabilities: { rdp: false },
    },
  ],
  // The real schema prefaults safety; the fixture must carry it too, because
  // safetyGate reads cfg.safety.refuseSelfSevering.
  safety: { refuseSelfSevering: true },
} as unknown as ControlConfig;

const passwordOf = (host: unknown): string | undefined =>
  (host as { ssh?: { password?: string } }).ssh?.password;

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-cred-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  calls.length = 0;
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async (host: unknown, _address: string, command: string) => {
      calls.push({ host, command });
      return { code: 0, stdout: 'ok\n', stderr: '', truncated: false, timedOut: false, durationMs: 1 };
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, CFG, sshStub);
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

describe('config inline password reaches the transport without touching the store', () => {
  it('delivers ssh.password to the resolved host at call time', async () => {
    const r = await tools.get('exec')!.cb({ host: 'pwbox', command: 'echo fixture' });
    expect(r.isError).toBeFalsy();
    expect(calls).toHaveLength(1);
    expect(passwordOf(calls[0].host)).toBe(INLINE_PW);
  });

  it('never writes the inline password into hosts.json, before or after a call', async () => {
    // The seed itself is refs-only (seedFromConfig copies user/port/keyPath/
    // passwordEnv and nothing else); prove it stays that way after a call too.
    expect(readFileSync(join(dir, 'hosts.json'), 'utf8')).not.toContain(INLINE_PW);
    await tools.get('exec')!.cb({ host: 'pwbox', command: 'echo fixture' });
    expect(readFileSync(join(dir, 'hosts.json'), 'utf8')).not.toContain(INLINE_PW);
  });

  it('leaves a refs-only host untouched (no invented password)', async () => {
    await tools.get('exec')!.cb({ host: 'refbox', command: 'echo fixture' });
    expect(passwordOf(calls.at(-1)!.host)).toBeUndefined();
  });

  it('leaves a runtime-created host untouched (no config entry to read)', async () => {
    await tools.get('exec')!.cb({ host: '192.0.2.99', command: 'echo fixture' });
    expect(passwordOf(calls.at(-1)!.host)).toBeUndefined();
  });
});