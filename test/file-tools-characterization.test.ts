// file-tools-characterization.test.ts — registry-level characterization of the
// five file tools the consolidation absorbs (file_upload, file_download,
// file_list, file_glob, file_search). Their only coverage before this file was
// transport-level (test/fileops.test.ts builds/parses commands), so a merge
// that flattens or renames a payload field would stay green. Same model as
// test/netprobe.test.ts: shapes and payloads pinned verbatim. Stubbed ssh,
// real registerTools, real host store (temp path).
//
// Written against the PRE-MERGE tool names first and observed green there;
// the calls below were then adapted to the merged dispatch (file_find /
// file_transfer with args.action) while every payload assertion stayed
// verbatim. Two input renames are the merge's admitted breaking changes:
// file_list's root parameter is now `path` (payload key stays remotePath),
// and file_search's pattern field is now `regex` (payload key stays pattern).
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { SshTransport, type ExecResult } from '../src/transports/ssh.js';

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
let execImpl: (cmd: string) => Promise<ExecResult>;
let listDirImpl: (remotePath: string) => Promise<unknown[]>;
const uploads: Array<[string, string]> = [];
const downloads: Array<[string, string]> = [];

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';

const result = (over: Partial<ExecResult> = {}): ExecResult => ({
  stdout: '',
  stderr: '',
  code: 0,
  signal: null,
  truncated: false,
  timedOut: false,
  durationMs: 1,
  ...over,
});

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-filechar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  uploads.length = 0;
  downloads.length = 0;
  execImpl = async () => result();
  listDirImpl = async () => [];
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async (_h: unknown, _addr: string, cmd: string) => execImpl(cmd),
    listDir: async (_h: unknown, _addr: string, remotePath: string) => listDirImpl(remotePath),
    uploadFile: async (_h: unknown, _addr: string, localPath: string, remotePath: string) => {
      uploads.push([localPath, remotePath]);
      return { bytes: 4 };
    },
    downloadFile: async (_h: unknown, _addr: string, remotePath: string, localPath: string) => {
      downloads.push([remotePath, localPath]);
      return { bytes: 9 };
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  await tools.get('host_remember')!.cb({ name: 'box', address: '192.0.2.10', os: 'linux' });
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

describe('file_list characterization', () => {
  it('renders entries and pins the structured payload verbatim', async () => {
    listDirImpl = async () => [
      { name: 'a.log', type: 'file', size: 12, mode: 'rw-r--r--', mtime: 1 },
      { name: 'sub', type: 'dir', mode: 'rwxr-xr-x', mtime: 2 },
    ];
    const r = await tools.get('file_find')!.cb({ args: { action: 'list', host: 'box', path: '/srv' } });
    const t = text(r);
    expect(t).toContain('2 entries in /srv on box');
    expect(t).toContain('file a.log 12B');
    expect(t).toContain('dir sub');
    expect(r.structuredContent).toEqual({
      host: 'box',
      remotePath: '/srv',
      total: 2,
      shown: 2,
      truncated: false,
      entries: [
        { name: 'a.log', type: 'file', size: 12, mode: 'rw-r--r--', mtime: 1 },
        { name: 'sub', type: 'dir', mode: 'rwxr-xr-x', mtime: 2 },
      ],
    });
  });

  it('caps at 500 entries, says so, and keeps the true total', async () => {
    listDirImpl = async () =>
      Array.from({ length: 501 }, (_, i) => ({ name: `f${i}`, type: 'file', size: i, mode: 'rw', mtime: i }));
    const r = await tools.get('file_find')!.cb({ args: { action: 'list', host: 'box', path: '/big' } });
    const sc = r.structuredContent!;
    expect(sc.total).toBe(501);
    expect(sc.shown).toBe(500);
    expect(sc.truncated).toBe(true);
    expect((sc.entries as unknown[]).length).toBe(500);
    expect(text(r)).toContain('showing first 500');
  });
});

describe('file_glob characterization', () => {
  it('parses find records newest-first and pins the payload', async () => {
    execImpl = async () => result({ stdout: '1700000002\t/srv/b.log\0' + '1700000001\t/srv/a.log\0' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'glob', host: 'box', pattern: '*.log', path: '/srv', maxResults: 200, timeoutMs: 30000 },
    });
    const t = text(r);
    expect(t).toContain('2 file(s) matching *.log under /srv on box');
    expect(t).toContain('/srv/b.log');
    expect(t).toContain('/srv/a.log');
    expect(r.structuredContent).toEqual({
      host: 'box',
      root: '/srv',
      pattern: '*.log',
      matches: 2,
      totalSeen: 2,
      capped: false,
      truncatedOutput: false,
      files: [
        { path: '/srv/b.log', mtimeMs: 1700000002000 },
        { path: '/srv/a.log', mtimeMs: 1700000001000 },
      ],
    });
  });

  it('keeps totalSeen distinct from matches when capped', async () => {
    execImpl = async () =>
      result({ stdout: '1700000003\t/srv/c.log\0' + '1700000002\t/srv/b.log\0' + '1700000001\t/srv/a.log\0' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'glob', host: 'box', pattern: '*.log', path: '/srv', maxResults: 2, timeoutMs: 30000 },
    });
    const sc = r.structuredContent!;
    expect(sc.matches).toBe(2);
    expect(sc.totalSeen).toBe(3);
    expect(sc.capped).toBe(true);
    expect(text(r)).toContain('3 matched, showing the newest 2');
  });
});

describe('file_search characterization', () => {
  it('parses path:line:text (colon-safe) and pins the payload', async () => {
    execImpl = async () => result({ stdout: 'srv/a.log:2:needle here\nsrv/b.log:9:another:colon\n' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'search', host: 'box', regex: 'needle', path: '.', maxResults: 200, timeoutMs: 30000 },
    });
    expect(r.structuredContent).toEqual({
      host: 'box',
      root: '.',
      pattern: 'needle',
      include: null,
      matches: 2,
      totalSeen: 2,
      capped: false,
      truncatedOutput: false,
      exitCode: 0,
      results: [
        { path: 'srv/a.log', line: 2, text: 'needle here' },
        { path: 'srv/b.log', line: 9, text: 'another:colon' },
      ],
    });
    expect(text(r)).toContain('2 match(es) for needle under . on box');
  });

  it('reports grep exit 1 as success-with-no-results, never a failure', async () => {
    execImpl = async () => result({ code: 1 });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'search', host: 'box', regex: 'needle', path: '.', maxResults: 200, timeoutMs: 30000 },
    });
    expect(r.isError).toBeUndefined();
    const sc = r.structuredContent!;
    expect(sc.matches).toBe(0);
    expect(sc.exitCode).toBe(1);
    expect(text(r)).toContain('0 match(es)');
    expect(text(r)).toContain('[grep exit 1 = no matches]');
  });

  it('refuses a real remote failure (exit >= 2) with code and hint', async () => {
    execImpl = async () => result({ code: 2, stderr: 'permission denied' });
    const r = await tools.get('file_find')!.cb({
      args: { action: 'search', host: 'box', regex: 'needle', path: '.', maxResults: 200, timeoutMs: 30000 },
    });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('file_find search in . on box: exit 2');
    const sc = r.structuredContent as { code: string; detail: { exitCode: number; root: string } };
    expect(sc.code).toBe('REMOTE_ERROR');
    expect(sc.detail.exitCode).toBe(2);
    expect(sc.detail.root).toBe('.');
  });
});

describe('file_upload characterization', () => {
  it('catches a missing local source locally, before any transfer', async () => {
    const missing = join(dir, 'no-such-file.bin');
    const r = await tools.get('file_transfer')!.cb({ description: 'shipping a fixture', args: { action: 'upload', host: 'box', remotePath: '/srv/x', localPath: missing } });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('Local source does not exist');
    const sc = r.structuredContent as { code: string; detail: { localPath: string } };
    expect(sc.code).toBe('BAD_ARGS');
    expect(sc.detail.localPath).toBe(missing);
    expect(uploads).toHaveLength(0);
  });

  it('refuses an existing remote destination unless overwrite:true, then transfers', async () => {
    // The `test -e` probe answers "exists": every destination is taken.
    execImpl = async () => result({ code: 0 });
    const local = join(dir, 'src.bin');
    writeFileSync(local, 'abcd');
    const blocked = await tools.get('file_transfer')!.cb({ description: 'shipping a fixture', args: { action: 'upload', host: 'box', remotePath: '/srv/x', localPath: local } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toContain('Remote destination already exists');
    expect(text(blocked)).toContain('Pass overwrite:true');
    expect(uploads).toHaveLength(0);
    const sent = await tools.get('file_transfer')!.cb({
      description: 'shipping a fixture',
      args: { action: 'upload', host: 'box', remotePath: '/srv/x', localPath: local, overwrite: true },
    });
    expect(text(sent)).toContain(`uploaded 4 bytes from ${local} to /srv/x on box`);
    expect(sent.structuredContent).toEqual({ host: 'box', remotePath: '/srv/x', localPath: local, bytes: 4 });
    expect(uploads).toEqual([[local, '/srv/x']]);
  });
});

describe('file_download characterization', () => {
  it('refuses an existing local destination unless overwrite:true, then downloads', async () => {
    const dest = join(dir, 'dest.bin');
    writeFileSync(dest, 'x');
    const blocked = await tools.get('file_transfer')!.cb({ description: 'pulling a report', args: { action: 'download', host: 'box', remotePath: '/srv/x', localPath: dest } });
    expect(blocked.isError).toBe(true);
    expect(text(blocked)).toContain('Local destination already exists');
    expect(text(blocked)).toContain('Pass overwrite:true');
    expect(downloads).toHaveLength(0);
    const got = await tools.get('file_transfer')!.cb({
      description: 'pulling a report',
      args: { action: 'download', host: 'box', remotePath: '/srv/x', localPath: dest, overwrite: true },
    });
    expect(text(got)).toContain(`downloaded 9 bytes from /srv/x to ${dest}`);
    expect(got.structuredContent).toEqual({ host: 'box', remotePath: '/srv/x', localPath: dest, bytes: 9 });
    expect(downloads).toEqual([['/srv/x', dest]]);
  });
});