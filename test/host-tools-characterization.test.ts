// host-tools-characterization.test.ts — host 5 -> 2 merge: post-merge pins.
//
// Provenance: the pre-merge surface (host_list, host_remember, host_forget,
// host_status, host_metrics as five separate tools) was characterized and run
// green at 27608e0 BEFORE the merge landed. This file is that characterization
// retargeted to the two merged action-tools in the merge phase, per lead's
// rulings:
//
//   1. The description collision resolves through nesting: the merged tools'
//      top-level description is the intent line (first key); host_remember's
//      persisted operator note became args.description on the `remember`
//      member and maps to the SAME store field — on-disk format unchanged.
//      With host_remember gone as a tool name, FIRST_KEY_EXEMPT is removed
//      from tool-contract.test.ts; the first-key pins below are the proof the
//      collision died.
//   2. host_probe(status): the reachability-vs-service separation and the RDP
//      result wording ("prerequisites present (NOT a verified session)") are
//      pinned verbatim against the merged tool description.
//   3. host_probe(metrics): null-with-matching-warning (never a guess) and the
//      decimal MB/GB (not MiB) declaration, pinned verbatim.
//   4. forget: keeps no-confirm (metadata, recoverable from config.toml seeds
//      on restart) and the merged description SAY so — pinned below.
//   5. Store lifecycle unchanged: store.save() per write, not in dispose.
//
// Unit 5 then folded the generic `status` tool (registry-wide overview) into
// host_probe as the `overview` action — body verbatim, minus its host-
// narrowing parameter. The pins below cover it: schema (no host parameter),
// the empty-store message, and a seeded sweep with probeTcp stubbed alongside
// probeHost. (The five-host merge predated that; its dead-name strings were
// retokened to host_registry/host_probe with no behaviour change — token
// hygiene, not a merge target.)
//
// Method notes:
//   - status is characterized by stubbing probeHost (vi.mock over netprobe.js
//     with importOriginal, everything else real). A missing stub throws loudly
//     instead of doing real ICMP/TCP — the fast tier does no real probes.
//   - metrics is characterized through the injected SshTransport stub: an
//     empty-stdout ExecResult makes parseLinuxMetrics take its "nothing was
//     parsed" path, which is exactly ruling 3's scenario — every field null
//     WITH a matching warning, never a guess.
//   - Raw cb calls bypass zod parsing; schema-level assertions use the
//     captured inputSchema's own .parse() (zod v4 unwrap: the registered
//     schema is a ZodEffects(superRefine) around z.object({description?,
//     args: discriminatedUnion})).
//   - Test order matters ONLY for the empty-registry list pin (the store is
//     process-wide); everything else is order-independent.

import { describe, it, expect, beforeEach, beforeAll, afterAll, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { SshTransport, type ExecResult } from '../src/transports/ssh.js';
import { HOST_DESCRIPTION_MAX } from '../src/hosts/store.js';

// The probeHost/probeTcp seams. vi.mock factories are hoisted, so the mutable
// state lives in vi.hoisted and the factory closes over it.
const probeStub = vi.hoisted(() => ({
  impl: null as null | ((host: { name: string; address: string }) => unknown),
  tcp: null as null | ((address: string, port: number) => { open: boolean }),
}));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  const overrideProbeHost = async (...args: Parameters<typeof actual.probeHost>) => {
    if (!probeStub.impl) {
      throw new Error('probeHost reached without a stub — characterization must not do real probes');
    }
    return probeStub.impl(args[0] as { name: string; address: string });
  };
  // Unit 5: the folded-in overview body probes each entry's ssh port with
  // probeTcp — stub it too; the fast tier does no real network.
  const overrideProbeTcp = async (address: string, port: number) => {
    if (!probeStub.tcp) {
      throw new Error('probeTcp reached without a stub — characterization must not do real probes');
    }
    return probeStub.tcp(address, port);
  };
  return {
    ...actual,
    probeHost: overrideProbeHost as typeof actual.probeHost,
    probeTcp: overrideProbeTcp as typeof actual.probeTcp,
  };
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
  probeStub.tcp = null;
});

const seed = async (name: string, over: Record<string, unknown> = {}): Promise<void> => {
  const r = await tools.get('host_registry')!.cb({ args: { action: 'remember', name, ...over } });
  if (r.isError) throw new Error(`seed ${name} failed: ${text(r)}`);
};

// zod v4 unwrap: the registered schema is a ZodEffects (superRefine) around
// z.object({ description?, args: discriminatedUnion }); each member is a
// ZodObject. Resolve a member's field shape by the action string it accepts.
const members = (toolName: string) => {
  const unwrap = (s: any): Record<string, any> =>
    typeof s?.safeParse === 'function' ? s._zod?.def?.shape : s;
  const shape = unwrap(tools.get(toolName)!.inputSchema);
  const args = shape.args as any;
  const options = (args.options ?? args._zod?.def?.options) as any[];
  const find = (action: string) => {
    const opt = options.find((o) => {
      try {
        unwrap(o).action.parse(action);
        return true;
      } catch {
        return false;
      }
    });
    if (!opt) throw new Error(`${toolName}: no member registered for action '${action}'`);
    return unwrap(opt) as Record<string, any>;
  };
  return { shape, options, find };
};

describe('inventory (post-merge)', () => {
  it('the two merged action-tools exist and the five old names do not', () => {
    expect(tools.has('host_probe')).toBe(true);
    expect(tools.has('host_registry')).toBe(true);
    for (const name of ['host_list', 'host_remember', 'host_forget', 'host_status', 'host_metrics']) {
      expect(tools.has(name), name).toBe(false);
    }
  });

  it('the registry-wide `status` tool is retired — its overview lives as host_probe(action "overview")', () => {
    // Unit 5 folded the flat `status` tool into host_probe. The token scanner
    // CANNOT prove this (SNAKE_RE requires an underscore, so bare `status` is
    // invisible to it) — the live census is the proof: the tool is absent, and
    // the overview action is present with no parameters beyond its
    // discriminator.
    expect(tools.has('status')).toBe(false);
    const { find } = members('host_probe');
    expect(Object.keys(find('overview')).sort()).toEqual(['action']);
  });
});

describe('host_registry — list behavior (empty-registry pin; must run before any seeding)', () => {
  it('on an empty store says so and points at host_registry / config.toml', async () => {
    const r = await tools.get('host_registry')!.cb({ args: { action: 'list' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(
      'no hosts known yet: reference a machine (host="user@address" on any host tool) or call host_registry (action "remember"); config.toml hosts are seeded at startup',
    );
    expect(sc(r)).toEqual({ hosts: [] });
  });
});

describe('host_probe(overview) — empty-store behavior (must run before any seeding)', () => {
  it('says no hosts known yet and points at host_registry, verbatim', async () => {
    const r = await tools.get('host_probe')!.cb({ args: { action: 'overview' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe('no hosts known yet: reference a machine (host="user@address") or call host_registry (action "remember")');
    expect(sc(r)).toEqual({ entries: [] });
  });

  it('status/metrics refuse without a host when nothing is known (no default to resolve)', async () => {
    for (const action of ['status', 'metrics']) {
      const r = await tools.get('host_probe')!.cb({ args: { action } });
      expect(r.isError, action).toBe(true);
      expect(sc(r).code, action).toBe('BAD_ARGS');
      expect(sc(r).hint, action).toBeTruthy();
    }
  });
});

describe('host_registry — list behavior (seeded)', () => {
  it('summarizes entries with usage UNSET treated as production, and says so', async () => {
    await seed('hostchar1', { address: '192.0.2.51', os: 'linux' });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'list' } });
    expect(r.isError).toBeUndefined();
    const t = text(r);
    expect(t).toContain('hostchar1 192.0.2.51 os=linux');
    expect(t).toContain('usage=production*'); // UNSET rendered as production with the asterisk
    expect(t).toContain('source=tool'); // entries created through a tool are source=tool, not runtime
    expect(t).toContain('pinned'); // new entries default to pinned
    expect(t).toContain('lastSeen=never');
    expect(t).toContain('* usage UNSET for: hostchar1 — assumed production (the restrictive reading). Classify with host_registry (action "remember", name=..., usage=development|workstation) so an assistant knows what it may touch.');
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

describe('host_probe — overview action (registry-wide sweep; unit 5 folded status in here)', () => {
  it('sweeps every known entry with a short TCP probe and reports per entry, honestly', async () => {
    await seed('overviewbox', { address: '192.0.2.56', os: 'linux' });
    probeStub.tcp = () => ({ open: false });
    const r = await tools.get('host_probe')!.cb({ args: { action: 'overview' } });
    expect(r.isError).toBeUndefined();
    const t = text(r);
    expect(t).toContain('overviewbox 192.0.2.56 os=linux');
    expect(t).toContain('ssh=closed/unreachable power=unreachable (power state not measured)');
    expect(t).toContain('(0d ago)');
    expect(t).toContain('usage UNSET for:');
    const entries = sc(r).entries as Record<string, unknown>[];
    const box = entries.find((e) => e.name === 'overviewbox');
    expect(box).toBeTruthy();
    expect(box!.sshReachableNow).toBe(false);
    expect(box!.power).toBe('unreachable (power state not measured)');
    expect(typeof box!.daysSinceContact).toBe('number');
  });
});

describe('host_probe — schema (rulings 2 + 3)', () => {
  it('tops out as { description?, args } with description FIRST (ratchet-proof)', () => {
    const { shape } = members('host_probe');
    expect(Object.keys(shape).sort()).toEqual(['args', 'description']);
    // The intent line is the first key like every other tool — the exemption
    // that existed for host_remember's persisted note is gone for good (ruling 1).
    expect(Object.keys(shape)[0]).toBe('description');
  });

  it('status member takes an optional host', () => {
    const { options, find } = members('host_probe');
    expect(options.length).toBe(3);
    const status = find('status');
    expect(Object.keys(status).sort()).toEqual(['action', 'host']);
    expect(() => status.host.parse(undefined)).not.toThrow();
  });

  it('overview member takes NO host parameter — registry-wide sweep (unit 5)', () => {
    const { find } = members('host_probe');
    expect(Object.keys(find('overview')).sort()).toEqual(['action']);
    expect(find('overview').action.parse('overview')).toBe('overview');
  });

  it('metrics member takes host + timeoutMs defaulting to 30000 within [100, 120000]', () => {
    const metrics = members('host_probe').find('metrics');
    expect(Object.keys(metrics).sort()).toEqual(['action', 'host', 'timeoutMs']);
    expect(metrics.timeoutMs.parse(undefined)).toBe(30000);
    expect(metrics.timeoutMs.parse(100)).toBe(100);
    expect(metrics.timeoutMs.parse(120000)).toBe(120000);
    expect(() => metrics.timeoutMs.parse(99)).toThrow();
    expect(() => metrics.timeoutMs.parse(120001)).toThrow();
  });

  it('carries every absorbed description verbatim: reachability separation + null honesty + registry-wide overview', () => {
    const d = tools.get('host_probe')!.description;
    // ruling 2 — host_status
    expect(d).toContain('It separates HOST reachability (does anything answer ping / ARP) from SSH-SERVICE reachability');
    expect(d).toContain('a refused or filtered port on a pinging host means the box is UP and only the SSH daemon is down, NOT that you should try to wake it');
    expect(d).toContain('Run this before any RDP tool when you do not know why a box will not connect');
    // ruling 3 — host_metrics
    expect(d).toContain('Every field a source cannot give is null with a matching note in warnings — never a guess');
    expect(d).toContain('Sizes are DECIMAL MB/GB (10^6 bytes), not MiB');
    // unit 5 — the folded registry-wide overview + the status/overview hazard split
    expect(d).toContain('sweeps EVERY known (or recently seen) machine');
    expect(d).toContain('Read-only; probes are short TCP connects, never logins');
    expect(d).toContain('Do not confuse the two overview-shaped actions');
    expect(d).toContain('takes NO host parameter');
  });
});

describe('host_probe — status result wording (probeHost stubbed; no real probes)', () => {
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
    const r = await tools.get('host_probe')!.cb({ args: { action: 'status', host: 'statusbox' } });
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
    const r = await tools.get('host_probe')!.cb({ args: { action: 'status', host: 'statusbox' } });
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
    const r = await tools.get('host_probe')!.cb({ args: { action: 'status', host: 'statusbox' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('rdp: prerequisites present (NOT a verified session) -- NLA satisfied; stored credential found');
  });

  it('marks a degraded alternate-interface answer as degraded', async () => {
    // statusalt was seeded with an alternate address below; primary silent.
    await seed('statusalt', { address: '192.0.2.65', alternateAddresses: ['192.0.2.66'] });
    probeStub.impl = () =>
      canned({
        name: 'statusalt',
        address: '192.0.2.66',
        interfaces: { '192.0.2.65': false, '192.0.2.66': true },
      });
    const r = await tools.get('host_probe')!.cb({ args: { action: 'status', host: 'statusalt' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('(via alternate 192.0.2.66; the primary 192.0.2.65 did not answer)');
  });
});

describe('host_probe — metrics behavior (empty stdout = the "source gave nothing" case)', () => {
  it('returns every field null WITH a matching warning, never a guess', async () => {
    await seed('metricsbox', { address: '192.0.2.71', os: 'linux' });
    // default respond -> empty stdout, code 0: parseLinuxMetrics finds no
    // ===NAME=== markers and refuses to invent anything.
    const r = await tools.get('host_probe')!.cb({ args: { action: 'metrics', host: 'metricsbox' } });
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

describe('host_registry — schema (ruling 1: the collision, resolved)', () => {
  it('tops out as { description?, args } with description FIRST — no exemption needed', () => {
    const { shape } = members('host_registry');
    expect(Object.keys(shape).sort()).toEqual(['args', 'description']);
    // THE PROOF: pre-merge, host_remember's schema had `address` first and
    // `description` was the PERSISTED note — the collision FIRST_KEY_EXEMPT
    // existed for. Post-merge the intent line is the first key and the note
    // lives at args.description on the remember member.
    expect(Object.keys(shape)[0]).toBe('description');
  });

  it('registers exactly the three old tools as members: list / remember / forget', () => {
    const { options } = members('host_registry');
    expect(options.length).toBe(3);
    for (const action of ['list', 'remember', 'forget']) {
      expect(() => members('host_registry').find(action)).not.toThrow();
    }
  });

  it('remember pins the sixteen old fields (plus action), note included', () => {
    const remember = members('host_registry').find('remember');
    expect(Object.keys(remember).sort()).toEqual([
      'action',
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
  });

  it('the persisted note still caps at HOST_DESCRIPTION_MAX chars', () => {
    const remember = members('host_registry').find('remember');
    expect(() => remember.description.parse('x'.repeat(HOST_DESCRIPTION_MAX))).not.toThrow();
    expect(() => remember.description.parse('x'.repeat(HOST_DESCRIPTION_MAX + 1))).toThrow();
  });

  it('forget takes exactly one required name', () => {
    const forget = members('host_registry').find('forget');
    expect(Object.keys(forget).sort()).toEqual(['action', 'name']);
    expect(() => forget.name.parse(undefined)).toThrow();
    expect(() => forget.name.parse('')).toThrow();
  });

  it('description carries every old stance verbatim, and ruling 4: forget SAYS no-confirm is safe', () => {
    const d = tools.get('host_registry')!.description;
    // old host_list stance
    expect(d).toContain('never any secrets');
    expect(d).toContain('seeded from config.toml at startup');
    expect(d).toContain('untouched for 30 days are pruned');
    // old host_remember stance
    expect(d).toContain('without touching config.toml or restarting');
    expect(d).toContain('an UNCLASSIFIED host is listed and treated as production everywhere');
    expect(d).toContain('NEW entries default to pinned=true');
    // ruling 4: the no-confirm text the old host_forget description never had
    expect(d).toContain('WITHOUT confirmation');
    expect(d).toContain('recoverable by restart');
    expect(d).toContain('config.toml seeds');
  });
});

describe('host_registry — remember behavior', () => {
  it('creates an entry and reports what was stored', async () => {
    const r = await tools
      .get('host_registry')!
      .cb({ args: { action: 'remember', name: 'hostchar2', address: '192.0.2.52', os: 'linux' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('remembered hostchar2 -> 192.0.2.52');
    expect(sc(r).entry).toMatchObject({ name: 'hostchar2', address: '192.0.2.52', os: 'linux' });
  });

  it('refuses a create without an address, pointing at list and name=', async () => {
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember', name: 'nobody-nowhere' } });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('host_registry (action "remember") needs address= to create a new entry');
    expect(text(r)).toContain('call host_registry (action "list") to see known entries, then host_registry (action "remember", name=..., ...) to update one');
  });

  it('refuses a leading-dash address at the door (F6)', async () => {
    const r = await tools
      .get('host_registry')!
      .cb({ args: { action: 'remember', name: 'dashbox', address: '--flag-injection' } });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('address must not start with "-"');
    expect(text(r)).toContain('pass a bare IP or hostname');
  });

  it('refuses a bogus usage instead of guessing, listing the allowed set', async () => {
    const r = await tools
      .get('host_registry')!
      .cb({ args: { action: 'remember', name: 'vaguebox', address: '192.0.2.55', usage: 'mostly-fine' } });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('usage must be one of production, development, workstation; got "mostly-fine"');
    expect(sc(r)).toMatchObject({ code: 'BAD_ARGS', detail: { allowed: ['production', 'development', 'workstation'] } });
  });

  it('updates: omitted fields are kept, the note maps to the same store field', async () => {
    await seed('hostchar3', { address: '192.0.2.53', os: 'linux', description: 'first note', usage: 'production' });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember', name: 'hostchar3', usage: 'development' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('updated hostchar3 -> 192.0.2.53');
    const entry = sc(r).entry as Record<string, unknown>;
    expect(entry.os).toBe('linux'); // omitted -> kept
    expect(entry.description).toBe('first note'); // omitted -> kept; the note lives on the record
    expect(entry.usage).toBe('development');
  });
});

describe('host_registry — forget behavior', () => {
  it('refuses an unknown name and lists what IS known', async () => {
    const r = await tools.get('host_registry')!.cb({ args: { action: 'forget', name: 'ghost-host' } });
    expect(r.isError).toBe(true);
    expect(text(r)).toContain('no known host matches "ghost-host"');
    expect(sc(r)).toMatchObject({ code: 'BAD_ARGS' });
    expect((sc(r).detail as { knownHosts: string[] }).knownHosts).toContain('hostchar1');
  });

  it('removes a known entry and reports the remaining count', async () => {
    await seed('hostchar4', { address: '192.0.2.54' });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'forget', name: 'hostchar4' } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toContain('forgot hostchar4 (192.0.2.54);');
    expect(sc(r)).toEqual({ removed: 'hostchar4' });
    const after = await tools.get('host_registry')!.cb({ args: { action: 'list' } });
    expect(text(after)).not.toContain('hostchar4');
  });
});