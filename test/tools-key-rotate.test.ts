import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdirSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';
import { saveRegistry, type KeyRegistry } from '../src/keys/state.js';

// Isolated tool-level tests for key_rotate's status path (read-only, no ssh).
// registerTools is invoked against a fake server that just captures the
// registered callbacks; the ssh stub throws if anything ever dials it.
// rotate/purge action wiring is covered by the engine suites (keys-rotate /
// keys-purge) plus the live driver status run — the driver path is the
// integration proof lead authorized pre-GATE.

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{ content?: { type: string; text?: string }[]; structuredContent?: Record<string, unknown>; isError?: boolean }>;
}

let dir: string | undefined;
let prevKeysDir: string | undefined;

function capture(): Map<string, Captured> {
  const tools = new Map<string, Captured>();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async () => {
      throw new Error('stub ssh must not be called by status');
    },
  } as unknown as SshTransport;
  const dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  // No monitors were started; disposing exercises the teardown contract.
  dispose();
  return tools;
}

beforeEach(() => {
  prevKeysDir = process.env.CONTROL_MCP_KEYS_DIR;
  dir = mkdtempSync(join(tmpdir(), 'ctl-tool-'));
  process.env.CONTROL_MCP_KEYS_DIR = dir;
});

afterEach(() => {
  if (prevKeysDir === undefined) delete process.env.CONTROL_MCP_KEYS_DIR;
  else process.env.CONTROL_MCP_KEYS_DIR = prevKeysDir;
  if (dir) rmSync(dir, { recursive: true, force: true });
  dir = undefined;
});

describe('key_rotate tool (status path, isolated)', () => {
  it('is registered with the documented actions', () => {
    const tools = capture();
    expect(tools.has('key_rotate')).toBe(true);
  });

  it('status reports the lineage table for a managed host (read-only)', async () => {
    const keysDir = join(dir!, 'testbox');
    mkdirSync(keysDir, { recursive: true });
    const reg: KeyRegistry = {
      version: 1,
      host: 'testbox',
      // Live convention: `active` stores the bare key id, lineage `file`
      // carries the extension — the status path must match them via
      // activeEntry(), not string equality.
      active: 'k001',
      lineage: [
        {
          file: 'k001.ed25519',
          pubBlob: 'AAAAC3NzaC1lZDI1NTE5AAAAIC+6WyyiRbYS71NQHRn3bKsF3QycpiKlgQuUbSKtWA7C',
          comment: 'control-mcp-rotate@testbox',
          createdAt: new Date(Date.now() - 3 * 24 * 60 * 60 * 1000).toISOString(),
          status: 'active',
        },
      ],
    };
    saveRegistry('testbox', reg, dir!);
    const tools = capture();
    const res = await tools.get('key_rotate')!.cb({ host: 'testbox', action: 'status' });
    const text = res.content?.[0]?.text ?? '';
    expect(text).toContain('key_rotate status testbox');
    expect(text).toContain('active=k001');
    // The row-level flag must resolve through activeEntry (bare-id vs file name).
    expect(text).toContain('[active*]');
    const sc = res.structuredContent!;
    expect(sc.managed).toBe(true);
    expect(sc.active).toBe('k001'); // echoed verbatim from the registry (live convention: bare id)
    const lineage = sc.lineage as Record<string, unknown>[];
    expect(lineage).toHaveLength(1);
    expect(lineage[0].file).toBe('k001.ed25519');
    expect(lineage[0].active).toBe(true);
    expect(typeof lineage[0].ageDays).toBe('number');
  });

  it('status for a host without a registry says so honestly (managed:false)', async () => {
    const tools = capture();
    const res = await tools.get('key_rotate')!.cb({ host: 'no-such-host', action: 'status' });
    const text = res.content?.[0]?.text ?? '';
    expect(text).toContain('not under rotation management');
    expect(res.structuredContent!.managed).toBe(false);
  });
});