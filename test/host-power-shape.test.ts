// ===========================================================================
// Shape-lock for the LAN power tools — C4 consolidation.
//
// History of this file (same protocol as test/net-probe-shape.test.ts):
//   * PRE-MERGE it pinned the old surface (host_reboot / host_shutdown side
//     by side, sharing the power shape) and passed 3/3 on the old registry -
//     baseline-green before anything changed.
//   * It was then rewritten to this merged host_power contract and run ONCE
//     against the old registry to prove it fails there (fail-before).
//   * POST-MERGE it must pass on the new registry (pass-after), including the
//     registered-name assertions proving host_reboot / host_shutdown are
//     genuinely gone - no aliases, no shims.
//
// The success path (the actual reboot/shutdown commands) is pinned by the
// PowerOps suites; this file locks the TOOL surface: names, schemas, and the
// refusal gates.
// ===========================================================================
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

describe('power tool surface (merged host_power)', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-power-shape-'));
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

  it('registers host_power and NOT the pre-merge names (no aliases, no shims)', () => {
    expect(tools.has('host_power')).toBe(true);
    expect(tools.has('host_reboot')).toBe(false);
    expect(tools.has('host_shutdown')).toBe(false);
    const desc = tools.get('host_power')!.description;
    expect(desc).toContain('reboot');
    expect(desc).toContain('shutdown');
  });

  it('pins the merged schema: host/action/confirm/timeoutMs', () => {
    const shape = tools.get('host_power')!.inputSchema;
    expect(Object.keys(shape).sort()).toEqual(['action', 'confirm', 'host', 'timeoutMs']);
    // action: required, exactly the two known directions - no default
    // direction for a power operation.
    expect(shape.action.parse('reboot')).toBe('reboot');
    expect(shape.action.parse('shutdown')).toBe('shutdown');
    expect(() => shape.action.parse(undefined)).toThrow();
    expect(() => shape.action.parse('restart')).toThrow();
    // confirm + timeoutMs carry the old shared shape over verbatim.
    expect(shape.confirm.parse(undefined)).toBeUndefined();
    expect(shape.confirm.parse('yes')).toBe('yes');
    expect(() => shape.confirm.parse('no')).toThrow();
    expect(shape.timeoutMs.parse(undefined)).toBe(15000);
  });

  it('refuses without confirm:"yes", naming the action', async () => {
    for (const action of ['reboot', 'shutdown']) {
      const res = await tools.get('host_power')!.cb({ action });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(res.structuredContent.message).toContain(action);
    }
  });
});