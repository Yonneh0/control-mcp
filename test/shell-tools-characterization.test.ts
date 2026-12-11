// shell-tools-characterization.test.ts — POST-MERGE form: the same 13 pins as
// the pre-merge characterization (root shell-tools-characterization.premerge.ts,
// committed first and green against the pre-merge tree), re-dispatched through
// the single merged `shell` tool. Deltas vs the pre-merge form, disclosed:
//   * dispatch: tools.get('shell_open'|'shell_run'|'shell_list'|'shell_close')
//     .cb({...}) -> tools.get('shell').cb({ args: { action: ... } });
//   * the safety-gate refusal detail now carries tool: 'shell' (the gate takes
//     the registered tool name, per the win_security/win_maintenance precedent);
//   * three user-facing strings were retargeted off the dead tool names: the
//     TIMEOUT message ("shell run on ...", "the next run interrupts ..."), its
//     hint ("retry the run on the same id ..."), and the unknown-session
//     SESSION_GONE ("list them with the shell tool's list action").
// Everything else — payloads, the KEPT contract, refusal ordering, the
// lifecycle promises the lead named — is pinned byte-identically to pre-merge.
// Registry-level coverage for these four was ZERO before this unit: the ssh-layer
// tests prove marker/resync mechanics, but nothing pinned the registry's honesty
// surface — the `resynced` flag, shell list's `[recoverable-after-timeout]`
// surfacing, the TIMEOUT refusal's "the session is KEPT" contract, or which
// refusals fire before any remote call. Same model as
// test/win-tools-characterization.test.ts and test/file-tools-characterization.test.ts.
//
// Unlike the win/file lanes the stubbed transport builds no commands: the shell
// path drives a live session, so the stub fakes the session lifecycle
// (open/get/run/list/close) and the tests pin what the REGISTRY does with it —
// pass-through payloads, refusal ordering, and the lifecycle promises.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { ControlError } from '../src/errors.js';
import type { SshTransport } from '../src/transports/ssh.js';

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

interface FakeSession {
  id: string;
  host: string;
  address: string;
  user: string;
  os: 'windows' | 'linux';
  createdAt: number;
  lastUsedAt: number;
  cwd: null;
  closed: boolean;
  cmdSeq: number;
  needsResync?: boolean;
}

interface RunResult {
  output: string;
  closed: boolean;
  timedOut: boolean;
  resynced: boolean;
}

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let sessions: Map<string, FakeSession>;
let seq: number;
let openCalls: Array<{ name: string; address: string }>;
let runCalls: Array<{ id: string; command: string; timeoutMs: number | undefined }>;
let closeCalls: string[];
let runBehavior: (id: string, command: string) => RunResult;
let openError: Error | null;

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

const FIXED_CREATED = 1_700_000_000_000;
const FIXED_USED = 1_700_000_001_000;
const FIXED_USED_ISO = new Date(FIXED_USED).toISOString();

const DEFAULT_RUN: RunResult = { output: 'hi\n[exit 0]', closed: false, timedOut: false, resynced: false };

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-shellchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  sessions = new Map();
  seq = 0;
  openCalls = [];
  runCalls = [];
  closeCalls = [];
  runBehavior = () => DEFAULT_RUN;
  openError = null;
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    openShell: async (h: { name: string; ssh: { user: string }; os: string }, address: string) => {
      openCalls.push({ name: h.name, address });
      if (openError) throw openError;
      const id = `sh-${++seq}`;
      const s: FakeSession = {
        id,
        host: h.name,
        address,
        user: h.ssh.user,
        os: h.os === 'windows' ? 'windows' : 'linux',
        createdAt: FIXED_CREATED,
        lastUsedAt: FIXED_USED,
        cwd: null,
        closed: false,
        cmdSeq: 0,
      };
      sessions.set(id, s);
      return s;
    },
    getSession: (id: string) => sessions.get(id),
    runInShell: async (id: string, command: string, timeoutMs?: number) => {
      runCalls.push({ id, command, timeoutMs });
      const s = sessions.get(id);
      if (!s) throw new ControlError('SESSION_GONE', `No such shell session: ${id}`);
      if (s.closed) throw new ControlError('SESSION_GONE', `Shell session ${id} closed`);
      return runBehavior(id, command);
    },
    listSessions: () => [...sessions.values()].map((s) => ({ ...s })),
    closeShell: async (id: string) => {
      closeCalls.push(id);
      const s = sessions.get(id);
      if (!s || s.closed) return false;
      // Faithful to the real closeShell: the session leaves the map entirely.
      sessions.delete(id);
      return true;
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  await tools.get('host_remember')!.cb({ name: 'shbox', address: '192.0.2.81', os: 'linux', user: 'opuser' });
  await tools.get('host_remember')!.cb({ name: 'noosbox', address: '192.0.2.82' });
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

const openSession = async (): Promise<string> => {
  const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'shbox' } });
  expect(r.isError).toBeUndefined();
  return String(sc(r).id);
};

describe('shell_open characterization', () => {
  it('open returns the session facts verbatim', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'shbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({ id: 'sh-1', host: 'shbox', address: '192.0.2.81', user: 'opuser' });
    expect(text(r)).toBe('shell session sh-1 open on shbox');
    expect(openCalls).toEqual([{ name: 'shbox', address: '192.0.2.81' }]);
  });

  it('refuses a host with no recorded OS before opening anything', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'noosbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
    expect(text(r)).toContain('has no recorded OS');
    expect(text(r)).toContain('must not guess the shell dialect');
    expect(openCalls, 'the OS gate must precede the open').toHaveLength(0);
  });

  it('reports an auth failure honestly (AUTH_FAILED), not as a session', async () => {
    openError = new ControlError('AUTH_FAILED', 'permission denied (publickey)');
    const r = await tools.get('shell')!.cb({ args: { action: 'open', host: 'shbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('AUTH_FAILED');
    expect(text(r)).toContain('permission denied (publickey)');
    expect(sessions.size, 'a failed open must not leave a phantom session').toBe(0);
  });
});

describe('shell_run characterization', () => {
  it('a clean run passes output through with resynced:false', async () => {
    const id = await openSession();
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'echo hi', timeoutMs: 5000 } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('hi\n[exit 0]');
    expect(sc(r)).toEqual({ id: 'sh-1', closed: false, output: 'hi\n[exit 0]', resynced: false });
    expect(runCalls).toEqual([{ id: 'sh-1', command: 'echo hi', timeoutMs: 5000 }]);
  });

  it('an unknown id refuses with SESSION_GONE before any remote call', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id: 'sh-z', command: 'x' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('SESSION_GONE');
    expect(text(r)).toContain("No such shell session: sh-z (list them with the shell tool's list action)");
    expect(runCalls).toHaveLength(0);
  });

  it('the safety gate runs before the session: stop-sshd is refused, override passes through', async () => {
    const id = await openSession();
    const refused = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'systemctl stop sshd' } });
    expect(refused.isError).toBe(true);
    expect(sc(refused).code).toBe('TRANSPORT_SEVERED_RISK');
    expect(text(refused)).toContain('stops the sshd that carries the current transport');
    expect(sc(refused).detail).toEqual({ tool: 'shell', host: 'shbox', command: 'systemctl stop sshd' });
    expect(runCalls, 'the gate must precede runInShell').toHaveLength(0);
    const overridden = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'systemctl stop sshd', override: 'sever-transport' } });
    expect(overridden.isError).toBeUndefined();
    expect(runCalls).toHaveLength(1);
  });

  it('TIMEOUT keeps the session: KEPT wording, honest payload, hint, and no close', async () => {
    const id = await openSession();
    runBehavior = () => ({ output: 'partial output', closed: false, timedOut: true, resynced: false });
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'sleep 99', timeoutMs: 100 } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('TIMEOUT');
    expect(sc(r).detail).toEqual({ id: 'sh-1', closed: false, timedOut: true });
    expect(text(r)).toContain('did not complete before the timeout');
    expect(text(r)).toContain("this command's output/exit cannot be attributed");
    // The lead-named artifact, verbatim (retargeted off the dead tool name):
    expect(text(r)).toContain('The session is KEPT — the next run interrupts the stuck command and resynchronises (cwd/env preserved).');
    expect(text(r)).toContain('Last output:');
    expect(text(r)).toContain('partial output');
    expect(String(sc(r).hint)).toContain('retry the run on the same id to recover it');
    expect(closeCalls, 'the registry must not close the session on timeout').toHaveLength(0);
    expect(sessions.get('sh-1')?.closed).toBe(false);
  });

  it('a resynced run prefixes the recovery note and reports resynced:true', async () => {
    const id = await openSession();
    runBehavior = () => ({ output: 'after resync\n[exit 0]', closed: false, timedOut: false, resynced: true });
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'pwd' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('[session resynchronised after a previous timeout; cwd/env preserved]\nafter resync\n[exit 0]');
    expect(sc(r)).toMatchObject({ resynced: true, output: 'after resync\n[exit 0]' });
  });

  it('a session that dies mid-call surfaces the transport SESSION_GONE', async () => {
    const id = await openSession();
    // Models the race the real transport hits: the session exists at lookup but
    // its channel closed before the command was written.
    sessions.get(id)!.closed = true;
    const r = await tools.get('shell')!.cb({ args: { action: 'run', id, command: 'x' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('SESSION_GONE');
    expect(text(r)).toContain('Shell session sh-1 closed');
  });
});

describe('shell_list characterization', () => {
  it('an empty list is honest about being empty', async () => {
    const r = await tools.get('shell')!.cb({ args: { action: 'list' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('no shell sessions are open');
    expect(sc(r)).toEqual({ sessions: [] });
  });

  it('needsResync surfaces as [recoverable-after-timeout], with the last-used time', async () => {
    sessions.set('sh-a', {
      id: 'sh-a', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux',
      createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 3,
    });
    sessions.set('sh-b', {
      id: 'sh-b', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux',
      createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 4,
      needsResync: true,
    });
    const r = await tools.get('shell')!.cb({ args: { action: 'list' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      `sh-a shbox open last-used=${FIXED_USED_ISO}\n` +
      `sh-b shbox open [recoverable-after-timeout] last-used=${FIXED_USED_ISO}`,
    );
    expect(sc(r)).toEqual({
      sessions: [
        { id: 'sh-a', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux', createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 3 },
        { id: 'sh-b', host: 'shbox', address: '192.0.2.81', user: 'opuser', os: 'linux', createdAt: FIXED_CREATED, lastUsedAt: FIXED_USED, cwd: null, closed: false, cmdSeq: 4, needsResync: true },
      ],
    });
  });
});

describe('shell_close characterization', () => {
  it('close frees the session and says so; the id then lists as gone', async () => {
    const id = await openSession();
    const r = await tools.get('shell')!.cb({ args: { action: 'close', id } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('closed sh-1');
    expect(sc(r)).toEqual({ id: 'sh-1', closed: true });
    expect(closeCalls).toEqual(['sh-1']);
    const after = await tools.get('shell')!.cb({ args: { action: 'list' } });
    expect(text(after)).toBe('no shell sessions are open');
  });

  it('an unknown or already-closed id is SESSION_GONE', async () => {
    const r1 = await tools.get('shell')!.cb({ args: { action: 'close', id: 'sh-none' } });
    expect(r1.isError).toBe(true);
    expect(sc(r1).code).toBe('SESSION_GONE');
    expect(text(r1)).toContain('Shell session sh-none is not open (already closed or never existed)');
    const id = await openSession();
    await tools.get('shell')!.cb({ args: { action: 'close', id } });
    const r2 = await tools.get('shell')!.cb({ args: { action: 'close', id } });
    expect(r2.isError).toBe(true);
    expect(sc(r2).code).toBe('SESSION_GONE');
  });
});