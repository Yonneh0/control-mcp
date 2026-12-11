// host-tools-characterization.test.ts — pre-merge pins for the `host` 5 -> 2 unit.
//
// Provenance: these tests describe the FIVE host tools as they exist at the
// commit BEFORE the merge (host_list, host_remember, host_forget, host_status,
// host_metrics). They were written and run green at that HEAD. The merge phase
// retargets them to the two merged action-tools (host_probe = status|metrics,
// host_registry = list|remember|forget) per lead's rulings:
//
//   1. The description collision resolves through nesting: the merged tools'
//      top-level description is the intent line (first key); host_remember's
//      persisted operator note becomes args.description on the `remember`
//      member and maps to the SAME store field — on-disk format unchanged.
//      With host_remember gone as a tool name, FIRST_KEY_EXEMPT is removed
//      from tool-contract.test.ts (the pin below records the collision state
//      that exemption exists for; its removal is the proof the collision died).
//   2. host_status: pin the reachability-vs-service separation verbatim and
//      the RDP result wording ("prerequisites present (NOT a verified session)").
//   3. host_metrics: pin null-with-matching-warning (never a guess) and the
//      decimal MB/GB (not MiB) declaration.
//   4. host_forget: keep no-confirm (metadata, recoverable from config.toml
//      seeds on restart) but SAY so in the merged action description. The pin
//      below records the pre-merge description text so the change is visible.
//   5. Store lifecycle unchanged: store.save() per write, not in dispose.
//
// The generic `status` tool (registry-wide overview, registry.ts ~:735) is
// deliberately OUT OF SCOPE — the unit is the five `host_*` tools only.
//
// Method notes:
//   - host_status is characterized by stubbing probeHost (vi.mock over
//     netprobe.js with importOriginal, everything else real). A missing stub
//     throws loudly instead of doing real ICMP/TCP — the fast tier does no
//     real probes.
//   - host_metrics is characterized through the injected SshTransport stub:
//     an empty-stdout ExecResult makes parseLinuxMetrics take its
//     "nothing was parsed" path, which is exactly ruling 3's scenario —
//     every field null WITH a matching warning, never a guess.
//   - Raw cb calls bypass zod parsing; schema-level assertions use the
//     captured inputSchema's own .parse().
//   - Test order matters ONLY for the empty-registry host_list pin (the
//     store is process-wide); everything else is order-independent.

import { describe, it, expect, beforeEach, beforeAll, afterAll, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { SshTransport, type ExecResult } from '../src/transports/ssh.js';
import { HOST_DESCRIPTION_MAX } from '../src/hosts/store.js';

// The probeHost seam. vi.mock factories are hoisted, so the mutable state
// lives in vi.hoisted and the factory closes over it.
const probeStub = vi.hoisted(() => ({
  impl: null as null | ((host: { name: string; address: string }) => unknown),
}));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  const overrideProbeHost = async (...args: Parameters<typeof actual.probeHost>) => {
    if (!probeStub.impl) {
      throw new Error('probeHost reached without a stub — characterization must not do real probes');
    }
    return probeStub.impl(args[0] as { name: string; address: string });
  };
  return { ...actual, probeHost: overrideProbeHost as typeof actual.probeHost };
});

type Captured = { description: string; inputSchema?: unknown; cb: (args: any) => Promise<any> };

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let respond: (cmd: string) => Promise<ExecResult>;
const seenCmds: string[] = [];

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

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

beforeAll(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-hostchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string; inputSchema?: unknown }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, inputSchema: def.inputSchema, cb });
    },
  };
  const sshStub = {
    exec: async (_h: unknown, _addr: string, cmd: string) => {
      seenCmds.push(cmd);
      return respond(cmd);
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
});

afterAll(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

beforeEach(() => {
  seenCmds.length = 0;
  respond = async () => result();
  probeStub.impl = null;
});

const seed = async (name: string, over: Record<string, unknown> = {}): Promise<void> => {
  const r = await tools.get('host_remember')!.cb({ name, ...over });
  if (r.isError) throw new Error(`seed ${name} failed: ${text(r)}`);
};

describe('inventory (pre-merge)', () => {
  it('the five host tools exist and the merged names do not yet', () => {
    for (const name of ['host_list', 'host_remember', 'host_forget', 'host_status', 'host_metrics']) {
      expect(tools.has(name), name).toBe(true);
    }
    expect(tools.has('host_probe')).toBe(false);
    expect(tools.has('host_registry')).toBe(false);
  });

  it('the registry-wide `status` tool exists and is outside this unit', () => {
    // `status` (overview of every known machine, cached facts + fresh ssh-port
    // probe) is NOT one of the five host_* tools in scope; it stays untouched.
    expect(tools.has('status')).toBe(true);
  });
});

describe('host_list — empty registry (must run before any seeding)', () => {
  it('is registered without an inputSchema (noArgs bucket)', () => {
    expect(tools.get('host_list')!.inputSchema).toBeUndefined();
  });

  it('describes itself as secret-free, config-seeded, and decaying', () => {
    expect(tools.get('host_list')!.description).toContain('never any secrets');
    expect(tools.get('host_list')!.description).toContain('seeded from config.toml at startup');
    expect(tools.get('host_list')!.description).toContain('untouched for 30 days are pruned');
  });

  it('on an empty store says so and points at host_remember / config.toml', async () => {
    const r = await tools.get('host_list')!.cb({});
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      'no hosts known yet: reference a machine (host="user@address" on any host tool) or call host_remember; config.toml hosts are seeded at startup',
    );
    expect(sc(r)).toEqual({ hosts: [] });
  });
});

describe('host_list — seeded', () => {
  it('summarizes entries with usage UNSET treated as production, and says so', async () => {
    await seed('hostchar1', { address: '192.0.2.51', os: 'linux' });
    const r = await tools.get('host_list')!.cb({});
    expect(r.isError).toBeUndefined();
    const t = text(r);
    expect(t).toContain('hostchar1 192.0.2.51 os=linux');
    expect(t).toContain('usage=production*'); // UNSET rendered as production with the asterisk
    expect(t).toContain('source=tool'); // entries created through a tool are source=tool, not runtime
    expect(t).toContain('pinned'); // new entries default to pinned
    expect(t).toContain('lastSeen=never');
    expect(t).toContain('* usage UNSET for: hostchar1 — assumed production (the restrictive reading). Classify with host_remember(name=..., usage=development|workstation) so an assistant knows what it may touch.');
    const hosts = sc(r).hosts as Record<string, unknown>[];
    expect(hosts).toHaveLength(1);
    expect(hosts[0]).toMatchObject({
      name: 'hostchar1',
      address: '192.0.2.51',
      os: 'linux',
      usage: 'production',
      usageDeclared: false,
      sshPort: 22,
      sshCredentialRef: null,
      rdpConfigured: false,
      source: 'tool',
      pinned: true,
      retentionDays: null, // pinned -> no decay window reported
    });
    expect(sc(r).usageUndeclared).toEqual(['hostchar1']);
  });
});

describe('host_remember — schema surface', () => {
  it('pins the sixteen fields, in the collision state ruling 1 resolves by nesting', () => {
    const shape = tools.get('host_remember')!.inputSchema as Record<string, unknown>;
    expect(Object.keys(shape).sort()).toEqual([
      'address',
      'aliases',
      'alternateAddresses',
      'description',
      'hostname',
      'lanIp',
      'mac',
      'name',
      'os',
      'passwordEnv',
      'pinned',
      'port',
      'privateKeyPath',
      'retentionDays',
      'usage',
      'user',
    ]);
    // THE COLLISION: `description` here is the PERSISTED operator note, not an
    // intent line, so it cannot be the first key — that is why FIRST_KEY_EXEMPT
    // exists in tool-contract.test.ts. After the merge this tool name is gone:
    // the intent line becomes the tool's top-level description and the note
    // becomes args.description on the `remember` member, mapping to the same
    // store field. When that lands, FIRST_KEY_EXEMPT is removed (ruling 1).
    expect(Object.keys(shape)[0]).toBe('address');
    expect('description' in shape).toBe(true);
  });

  it('caps the persisted note at HOST_DESCRIPTION_MAX chars', () => {
    const shape = tools.get('host_remember')!.inputSchema as Record<string, { parse(v: unknown): unknown }>;
    expect(() => shape.description!.parse('x'.repeat(HOST_DESCRIPTION_MAX))).not.toThrow();
    expect(() => shape.description!.parse('x'.repeat(HOST_DESCRIPTION_MAX + 1))).toThrow();
  });

  it('describes the classification stance verbatim', () => {
    const d = tools.get('host_remember')!.description;
    expect(d).toContain('without touching config.toml or restarting');
    expect(d).toContain('an UNCLASSIFIED host is listed and treated as production everywhere');
    expect(d).toContain('NEW entries default to pinned=true');
  });
});

describe('host_remember — behavior', () => {
  it('creates an entry and reports what was stored', async () => {
    const r = await tools.get('host_remember')!.cb({ name: 'hostchar2', address: '192.0.2.52', os: 'linux' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('remembered hostchar2 -> 192.0.2.52');
    expect(sc(r).entry).toMatchObject({ name: 'hostchar2', address: '192.0.2.52', os: 'linux' });
  });

  it('refuses a create without an address, pointing at host_list and name=', async () => {
    const r = await tools.get('host_remember')!.cb({ name: 'nobody-nowhere' });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('host_remember needs address= to create a new entry');
    expect(text(r)).toContain('call host_list to see known entries, then host_remember(name=..., ...) to update one');
  });

  it('refuses a leading-dash address at the door (F6)', async () => {
    const r = await tools.get('host_remember')!.cb({ name: 'dashbox', address: '--flag-injection' });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('address must not start with "-"');
    expect(text(r)).toContain('pass a bare IP or hostname');
  });

  it('refuses a bogus usage instead of guessing, listing the allowed set', async () => {
    const r = await tools.get('host_remember')!.cb({ name: 'vaguebox', address: '192.0.2.55', usage: 'mostly-fine' });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('usage must be one of production, development, workstation; got "mostly-fine"');
    expect(sc(r)).toMatchObject({ code: 'BAD_ARGS', detail: { allowed: ['production', 'development', 'workstation'] } });
  });

  it('updates: omitted fields are kept, the note maps to the same store field', async () => {
    await seed('hostchar3', { address: '192.0.2.53', os: 'linux', description: 'first note', usage: 'production' });
    const r = await tools.get('host_remember')!.cb({ name: 'hostchar3', usage: 'development' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('updated hostchar3 -> 192.0.2.53');
    const entry = sc(r).entry as Record<string, unknown>;
    expect(entry.os).toBe('linux'); // omitted -> kept
    expect(entry.description).toBe('first note'); // omitted -> kept; the note lives on the record
    expect(entry.usage).toBe('development');
  });
});

describe('host_forget — schema + behavior', () => {
  it('takes exactly one required name', () => {
    const shape = tools.get('host_forget')!.inputSchema as Record<string, { parse(v: unknown): unknown }>;
    expect(Object.keys(shape)).toEqual(['name']);
    expect(() => shape.name!.parse(undefined)).toThrow();
    expect(() => shape.name!.parse('')).toThrow();
  });

  it('records the pre-merge description (ruling 4: the merged action must SAY no-confirm is safe)', () => {
    // Pre-merge text never states the no-confirm stance; it only implies
    // recoverability via the config.toml-seeds clause. The merged `forget`
    // action description must say so explicitly (metadata, recoverable by
    // restart from config.toml seeds). This pin exists so review can see the
    // text change; it is retargeted in the merge phase.
    const d = tools.get('host_forget')!.description;
    expect(d).toBe('Remove a sticky host entry from the registry (config.toml seeds re-add it on next startup if still declared there).');
  });

  it('refuses an unknown name and lists what IS known', async () => {
    const r = await tools.get('host_forget')!.cb({ name: 'ghost-host' });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('no known host matches "ghost-host"');
    expect(sc(r)).toMatchObject({ code: 'BAD_ARGS' });
    expect((sc(r).detail as { knownHosts: string[] }).knownHosts).toContain('hostchar1');
  });

  it('removes a known entry and reports the remaining count', async () => {
    await seed('hostchar4', { address: '192.0.2.54' });
    const r = await tools.get('host_forget')!.cb({ name: 'hostchar4' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('forgot hostchar4 (192.0.2.54);');
    expect(sc(r)).toEqual({ removed: 'hostchar4' });
    const after = await tools.get('host_list')!.cb({});
    expect(text(after)).not.toContain('hostchar4');
  });
});

describe('host_status — schema + description (ruling 2)', () => {
  it('takes an optional host', () => {
    const shape = tools.get('host_status')!.inputSchema as Record<string, { parse(v: unknown): unknown }>;
    expect(Object.keys(shape)).toEqual(['host']);
    expect(() => shape.host!.parse(undefined)).not.toThrow();
  });

  it('pins the reachability-vs-service separation verbatim', () => {
    const d = tools.get('host_status')!.description;
    expect(d).toContain('It separates HOST reachability (does anything answer ping / ARP) from SSH-SERVICE reachability');
    expect(d).toContain('a refused or filtered port on a pinging host means the box is UP and only the SSH daemon is down, NOT that you should try to wake it');
    expect(d).toContain('Run this before any RDP tool when you do not know why a box will not connect');
  });
});

describe('host_status — result wording (probeHost stubbed; no real probes)', () => {
  const canned = (over: Record<string, unknown> = {}) => ({
    name: 'statusbox',
    address: '192.0.2.61',
    os: 'linux',
    hostUp: true,
    interfaces: { '192.0.2.61': true },
    ssh: { reachable: false, listening: false, state: 'refused', user: 'opuser', error: 'connect ECONNREFUSED 192.0.2.61:22' },
    rdp: { available: false, reason: 'not declared', code: 'not-declared' as const },
    ...over,
  });

  it('a refused ssh port on a pinged box reads UP — never a wake hint', async () => {
    await seed('statusbox', { address: '192.0.2.61', os: 'linux' });
    let seenHost: string | undefined;
    probeStub.impl = (h) => {
      seenHost = h.name;
      return canned();
    };
    const r = await tools.get('host_status')!.cb({ host: 'statusbox' });
    expect(r.isError).toBeUndefined();
    expect(seenHost).toBe('statusbox'); // resolved from the registry before probing
    const t = text(r);
    expect(t).toContain('host statusbox via 192.0.2.61');
    expect(t).toContain('host: UP (pinged 192.0.2.61)');
    expect(t).toContain('192.0.2.61: ping ok');
    expect(t).toContain(
      'ssh: NOT LISTENING — the host is UP (it answered and refused the TCP connect on :22); the SSH service is stopped or not started yet (common seconds after boot). Do NOT try to wake this box',
    );
    expect(t).toContain('rdp: refused -- not declared');
    expect(sc(r).status).toMatchObject({ name: 'statusbox', hostUp: true });
    expect(sc(r).rdpVerdict).toMatchObject({ available: false });
  });

  it('a listening-but-unfinished ssh handshake still reads "the box is UP — do NOT wake it"', async () => {
    probeStub.impl = () =>
      canned({
        ssh: { reachable: false, listening: true, state: 'listening', user: 'opuser' },
      });
    const r = await tools.get('host_status')!.cb({ host: 'statusbox' });
    expect(r.isError).toBeUndefined();
    const t = text(r);
    expect(t).toContain('ssh: LISTENING — :22 is open and the daemon answered, but the SSH handshake did not complete');
    expect(t).toContain('The box is UP and the service is answering — do NOT wake it; retry shortly');
  });

  it('renders RDP as "prerequisites present (NOT a verified session)" when available', async () => {
    probeStub.impl = () =>
      canned({
        rdp: { available: true, reason: 'NLA satisfied; stored credential found' },
      });
    const r = await tools.get('host_status')!.cb({ host: 'statusbox' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('rdp: prerequisites present (NOT a verified session) -- NLA satisfied; stored credential found');
  });

  it('marks a degraded alternate-interface answer as degraded', async () => {
    // hostchar-alt was seeded with an alternate address below; primary silent.
    await seed('statusalt', { address: '192.0.2.65', alternateAddresses: ['192.0.2.66'] });
    probeStub.impl = () =>
      canned({
        name: 'statusalt',
        address: '192.0.2.66',
        interfaces: { '192.0.2.65': false, '192.0.2.66': true },
      });
    const r = await tools.get('host_status')!.cb({ host: 'statusalt' });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('(via alternate 192.0.2.66; the primary 192.0.2.65 did not answer)');
  });
});

describe('host_metrics — schema (ruling 3)', () => {
  it('takes host + timeoutMs defaulting to 30000 within [100, 120000]', () => {
    const shape = tools.get('host_metrics')!.inputSchema as Record<string, { parse(v: unknown): unknown }>;
    expect(Object.keys(shape).sort()).toEqual(['host', 'timeoutMs']);
    expect(shape.timeoutMs!.parse(undefined)).toBe(30000);
    expect(shape.timeoutMs!.parse(100)).toBe(100);
    expect(shape.timeoutMs!.parse(120000)).toBe(120000);
    expect(() => shape.timeoutMs!.parse(99)).toThrow();
    expect(() => shape.timeoutMs!.parse(120001)).toThrow();
  });

  it('declares null-with-warning honesty and DECIMAL MB/GB verbatim', () => {
    const d = tools.get('host_metrics')!.description;
    expect(d).toContain('Every field a source cannot give is null with a matching note in warnings — never a guess');
    expect(d).toContain('Sizes are DECIMAL MB/GB (10^6 bytes), not MiB');
  });
});

describe('host_metrics — behavior (empty stdout = the "source gave nothing" case)', () => {
  it('returns every field null WITH a matching warning, never a guess', async () => {
    await seed('metricsbox', { address: '192.0.2.71', os: 'linux' });
    // default respond -> empty stdout, code 0: parseLinuxMetrics finds no
    // ===NAME=== markers and refuses to invent anything.
    const r = await tools.get('host_metrics')!.cb({ host: 'metricsbox' });
    expect(r.isError).toBeUndefined();
    expect(seenCmds).toHaveLength(1); // exactly one remote snapshot command
    const t = text(r);
    expect(t).toContain('metricsbox (linux):');
    expect(t).toContain('up -, load -, cpu -, mem -');
    expect(t).toContain('warnings: no ===NAME=== markers in stdout — nothing was parsed (the snapshot command did not run, or produced no output)');
    const s = sc(r);
    expect(s.host).toBe('metricsbox');
    expect(s.hostname).toBeNull();
    expect(s.uptimeSec).toBeNull();
    expect(s.loadAvg).toBeNull();
    expect(s.cpuCount).toBeNull();
    expect(s.memUsedMb).toBeNull();
    expect(s.memTotalMb).toBeNull();
    expect(s.disks).toEqual([]);
    expect(s.warnings).toEqual([
      'no ===NAME=== markers in stdout — nothing was parsed (the snapshot command did not run, or produced no output)',
    ]);
  });
});