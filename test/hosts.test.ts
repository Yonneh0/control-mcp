// hosts.test.ts — the host store and host-level tools' one test file: store
// parse/resolve/normalize units, the address-change fact-drop contract
// (STORE-1r), the operator-classification surface, the D6 overwrite and
// leading-dash refusal guards, and the config inline-password re-attach
// contract. Merged from hosts-store / host-address-change /
// tools-host-classification / overwrite-dash-guards / tools-config-credentials;
// every case title preserved verbatim. The three tool-boundary files shared
// identical Captured/harness scaffolding: the declarations are kept once (from
// host-address-change), and the file-scope beforeEach/afterEach of
// tools-host-classification and tools-config-credentials were moved inside
// their describes so in the merged file they wrap only their own suite (the
// same per-test scope they had in their own files). tools-config-credentials'
// unconditional rmSync(dir) became rmSync(dir!) under the shared optional
// declaration — equivalent because its beforeEach always sets dir. The
// netprobe ping/probeTcp mock comes from overwrite-dash-guards and spreads the
// real module, so every other suite keeps the real netprobe functions.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import {
  HostStore,
  HostResolveError,
  HOST_DESCRIPTION_MAX,
  hostClassification,
  hostUsageOf,
  parseHostRef,
  sanitizeHostName,
  toResolvedHost,
  type HostEntry,
} from '../src/hosts/store.js';
import type { SshTransport } from '../src/transports/ssh.js';
import type { HostConfig } from '../src/config/schema.js';
import type { ControlConfig } from '../src/config/schema.js';

describe('parseHostRef', () => {
  it('parses the bare forms', () => {
    expect(parseHostRef('n100')).toEqual({ address: 'n100' });
    expect(parseHostRef('192.0.2.10')).toEqual({ address: '192.0.2.10' });
    expect(parseHostRef('192.0.2.10:2222')).toEqual({ address: '192.0.2.10', port: 2222 });
  });
  it('parses user@address[:port]', () => {
    expect(parseHostRef('root@192.0.2.10')).toEqual({ user: 'root', address: '192.0.2.10' });
    expect(parseHostRef('admin@box.local:2202')).toEqual({ user: 'admin', address: 'box.local', port: 2202 });
  });
  it('rejects garbage instead of guessing', () => {
    expect(parseHostRef('two words')).toBeNull();
    expect(parseHostRef('host:0')).toBeNull();
    expect(parseHostRef('host:70000')).toBeNull();
    expect(parseHostRef('a@b@c')).toBeNull();
  });
});

describe('sanitizeHostName', () => {
  it('keeps names env-var-derivable', () => {
    expect(sanitizeHostName('192.0.2.10')).toBe('192-0-2-10');
    expect(sanitizeHostName('box local')).toBe('box-local');
    expect(sanitizeHostName('***')).toBe('host');
  });
});

describe('HostStore', () => {
  let dir: string;
  let path: string;
  let clock: number;
  const now = () => clock;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'control-mcp-store-'));
    path = join(dir, 'hosts.json');
    clock = 1_800_000_000_000;
  });
  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  const cfgHost = (name: string, address: string): HostConfig =>
    ({
      name,
      address,
      os: 'linux',
      ssh: { port: 22, user: name },
      alternateAddresses: [],
      capabilities: { rdp: false },
    }) as HostConfig;

  it('resolves a lone entry without an explicit name', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'alpha', address: '192.0.2.1' });
    expect(store.resolve().name).toBe('alpha');
  });

  it('refuses to guess when several entries exist', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'alpha', address: '192.0.2.1' });
    store.upsert({ name: 'beta', address: '192.0.2.2' });
    expect(() => store.resolve()).toThrow(HostResolveError);
    try {
      store.resolve();
    } catch (err) {
      expect((err as HostResolveError).detail?.knownHosts).toEqual(['alpha', 'beta']);
    }
  });

  it('makes a referenced address sticky and records user@host login forms', () => {
    const store = new HostStore(path, { now });
    const created = store.resolve('root@192.0.2.50:2202');
    expect(created.source).toBe('runtime');
    expect(created.ssh).toMatchObject({ user: 'root', port: 2202 });
    // second reference by bare address keeps the recorded login
    const again = store.resolve('192.0.2.50');
    expect(again.name).toBe(created.name);
    expect(again.ssh?.user).toBe('root');
  });

  it('rejects unparseable references', () => {
    const store = new HostStore(path, { now });
    expect(() => store.resolve('not a host')).toThrow(HostResolveError);
  });

  it('prunes entries untouched past the retention window only', () => {
    const store = new HostStore(path, { now, pruneAfterDays: 30 });
    store.upsert({ name: 'fresh', address: '192.0.2.1' });
    store.upsert({ name: 'stale', address: '192.0.2.2' });
    store.touch('stale', true);
    clock += 31 * 24 * 60 * 60 * 1000;
    store.upsert({ name: 'fresh', address: '192.0.2.1' });
    store.touch('fresh', true);
    const removed = store.prune();
    expect(removed).toEqual(['stale']);
    expect(store.all().map((e) => e.name)).toEqual(['fresh']);
  });

  it('never stores password values, even if a hand-edited file carries one', () => {
    writeFileSync(
      path,
      JSON.stringify({ version: 1, hosts: [{ name: 'x', address: '192.0.2.9', firstSeen: 1_800_000_000_000 - 86_400_000, ssh: { port: 22, user: 'u', password: 'hunter2' } }] }),
      'utf8',
    );
    const store = new HostStore(path, { now });
    const entry = store.get('x');
    expect(entry?.ssh?.user).toBe('u');
    expect(JSON.stringify(entry)).not.toContain('hunter2');
  });

  it('persists across instances', () => {
    const a = new HostStore(path, { now });
    a.upsert({ name: 'keep', address: '192.0.2.3', os: 'windows' });
    a.save();
    const b = new HostStore(path, { now });
    expect(b.get('keep')?.os).toBe('windows');
    const raw = JSON.parse(readFileSync(path, 'utf8'));
    expect(raw.hosts[0].name).toBe('keep');
  });

  it('seeds from config without erasing runtime facts or credential refs', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'n100', address: '192.0.2.10', ssh: { port: 22, user: 'ops', privateKeyPath: 'C:\\keys\\id_ed25519' } });
    store.touch('n100', true);
    const seenBefore = store.get('n100')?.lastSeen;
    store.seedFromConfig([cfgHost('n100', '192.0.2.10')]);
    const entry = store.get('n100') as HostEntry;
    expect(entry.lastSeen).toBe(seenBefore);
    expect(entry.ssh?.privateKeyPath).toBe('C:\\keys\\id_ed25519');
    expect(entry.ssh?.user).toBe('n100');
    // provenance sticks: a host learned at runtime stays runtime-tagged even
    // if config.toml also declares it; a host only config knows seeds as config.
    expect(entry.source).toBe('runtime');
    store.seedFromConfig([cfgHost('from-config', '192.0.2.77')]);
    expect(store.get('from-config')?.source).toBe('config');
  });

  it('never prunes pinned entries, however old', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'keeper', address: '192.0.2.1', pinned: true });
    clock += 400 * 24 * 60 * 60 * 1000;
    expect(store.prune()).toEqual([]);
    expect(store.get('keeper')?.pinned).toBe(true);
  });

  it('honors a per-entry retention window over the store-wide one', () => {
    const store = new HostStore(path, { now, pruneAfterDays: 30 });
    store.upsert({ name: 'short', address: '192.0.2.1', retentionDays: 2 });
    store.upsert({ name: 'long', address: '192.0.2.2' });
    clock += 3 * 24 * 60 * 60 * 1000;
    expect(store.prune()).toEqual(['short']);
    expect(store.get('long')?.name).toBe('long');
  });

  it('keeps pinned/retention across updates that omit them, and across reloads', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'keep', address: '192.0.2.1', pinned: true, retentionDays: 7 });
    store.upsert({ name: 'keep', address: '192.0.2.1', os: 'linux', hostname: 'keep-host' });
    store.upsert({ name: 'keep', address: '192.0.2.1' });
    expect(store.get('keep')).toMatchObject({ pinned: true, retentionDays: 7, os: 'linux', hostname: 'keep-host' });
    store.upsert({ name: 'keep', pinned: false });
    expect(store.get('keep')?.pinned).toBe(false);
    store.save();
    const reloaded = new HostStore(path, { now });
    expect(reloaded.get('keep')).toMatchObject({ pinned: false, retentionDays: 7 });
  });

  it('seeds config without clobbering a runtime-recorded ssh port, but honours a declared one', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'n1', address: '192.0.2.10', ssh: { port: 2202, user: 'ops' } });
    const portless: HostConfig = {
      name: 'n1',
      address: '192.0.2.10',
      os: 'linux',
      ssh: { user: 'ops' },
      alternateAddresses: [],
      capabilities: { rdp: false },
    } as HostConfig;
    store.seedFromConfig([portless]);
    expect(store.get('n1')?.ssh?.port).toBe(2202);
    store.seedFromConfig([{ ...portless, ssh: { user: 'ops', port: 22 } }]);
    expect(store.get('n1')?.ssh?.port).toBe(22);
  });

  it('toResolvedHost fills transport defaults honestly', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'plain', address: '192.0.2.7' });
    const host = toResolvedHost(store.get('plain') as HostEntry);
    expect(host.os).toBe('unknown');
    expect(host.ssh).toMatchObject({ port: 22, user: '' });
    expect(host.capabilities.rdp).toBe(false);
  });

  describe('operator classification (description + usage)', () => {
    it('treats an unclassified host as production and says the default out loud', () => {
      const store = new HostStore(path, { now });
      store.upsert({ name: 'bare', address: '192.0.2.20' });
      const e = store.get('bare') as HostEntry;
      expect(e.usage).toBeUndefined();
      expect(hostUsageOf(e)).toEqual({ usage: 'production', explicit: false });
      expect(hostClassification(e)).toMatch(/usage=production \(UNSET/);
      expect(hostClassification(e)).toMatch(/no description recorded/);
    });

    it('records description and usage, and they survive save/load', () => {
      const store = new HostStore(path, { now });
      store.upsert({ name: 'dev1', address: '192.0.2.21', description: 'Development Linux Server (Vulkan)', usage: 'development' });
      store.save();
      const reloaded = new HostStore(path, { now });
      expect(reloaded.get('dev1')).toMatchObject({ description: 'Development Linux Server (Vulkan)', usage: 'development' });
      expect(hostUsageOf(reloaded.get('dev1') as HostEntry)).toEqual({ usage: 'development', explicit: true });
      expect(hostClassification(reloaded.get('dev1') as HostEntry)).toContain('usage=development');
    });

    it('keeps the classification when an update does not mention it', () => {
      const store = new HostStore(path, { now });
      store.upsert({ name: 'ws1', address: '192.0.2.22', description: 'User Windows Workstation', usage: 'workstation' });
      store.upsert({ name: 'ws1', mac: 'AA-BB-CC-DD-EE-FF' });
      expect(store.get('ws1')).toMatchObject({
        description: 'User Windows Workstation',
        usage: 'workstation',
        mac: 'AA-BB-CC-DD-EE-FF',
      });
    });

    it('degrades a hand-edited bogus usage to unset — the restrictive reading', () => {
      writeFileSync(
        path,
        JSON.stringify({
          version: 1,
          hosts: [{ name: 'odd', address: '192.0.2.23', firstSeen: clock, usage: 'prod', description: 'x'.repeat(5000) }],
        }) + '\n',
        'utf8',
      );
      const e = new HostStore(path, { now }).get('odd') as HostEntry;
      expect(e.usage).toBeUndefined();
      expect(hostUsageOf(e).usage).toBe('production');
      // A huge hand-edited note cannot become a context flood on every status call.
      expect((e.description ?? '').length).toBeLessThanOrEqual(HOST_DESCRIPTION_MAX);
      expect(e.description).toMatch(/…$/);
    });

    it('rides through toResolvedHost so a power tool can see what it is about to cut', () => {
      const store = new HostStore(path, { now });
      store.upsert({ name: 'inf1', address: '192.0.2.24', description: 'Production Linux Inference Server', usage: 'production' });
      const host = toResolvedHost(store.get('inf1') as HostEntry);
      expect(host.description).toBe('Production Linux Inference Server');
      expect(host.usage).toBe('production');
    });
  });

  it('round-trips the ssh passwordEnv reference through save/reload', () => {
    // Regression (cycle-2 F-1): normalize() used to drop ssh.passwordEnv on
    // load, so a custom env-var credential reference silently evaporated
    // across restarts and the transport fell back to the CONTROL_MCP_PW_<HOST>
    // convention alone. A reference is not a secret — only password VALUES are
    // never stored (store.ts header) — so the reference must survive.
    const a = new HostStore(path, { now });
    a.upsert({ name: 'alpha', address: '192.0.2.1', ssh: { user: 'op', passwordEnv: 'MY_CUSTOM_PW_VAR' } });
    a.save();
    const b = new HostStore(path, { now });
    expect(b.get('alpha')?.ssh?.passwordEnv).toBe('MY_CUSTOM_PW_VAR');
    expect(toResolvedHost(b.get('alpha') as HostEntry).ssh.passwordEnv).toBe('MY_CUSTOM_PW_VAR');
  });

  // STORE-2 / STORE-1: the registry invariant is "a name, alias, or address
  // resolves to exactly one entry" (config.toml enforces it at load via
  // schema.ts superRefine). The runtime store must not be the soft path. The
  // lead reproduced it live on MSI: host_remember(name="msi-2222",
  // address="MSI") resolved "MSI" CASE-INSENSITIVELY to the entry NAMED "msi",
  // merged the patch into it, silently dropped the requested name, and rewrote
  // msi's address (10.255.0.11) to the hostname; a temporary alias description
  // stuck to msi across later updates. These tests mirror that shape exactly.
  it('refuses a name whose address resolves to a DIFFERENT entry, case-insensitively, naming both (MSI live repro)', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'msi', address: '10.255.0.11', description: 'the workstation' });
    let err: HostResolveError | undefined;
    try {
      store.upsert({ name: 'msi-2222', address: 'MSI', description: 'temporary test alias' });
    } catch (e) {
      err = e as HostResolveError;
    }
    expect(err).toBeInstanceOf(HostResolveError);
    expect(err!.message).toContain('msi-2222');
    expect(err!.message).toContain('msi');
    expect(err!.detail).toMatchObject({ requested: 'msi-2222', takenBy: 'msi', identifier: 'MSI' });
    // Nothing mutated: no phantom entry, the owner's address and description
    // intact, and the refused patch's description landed nowhere.
    expect(store.get('msi-2222')).toBeUndefined();
    const msi = store.get('msi') as HostEntry;
    expect(msi.address).toBe('10.255.0.11');
    expect(msi.description).toBe('the workstation');
    expect(store.all().some((e) => e.description === 'temporary test alias')).toBe(false);
  });

  it('refuses an alias that claims another entry (name-vs-alias shape)', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'web1', address: '192.0.2.10' });
    let err: HostResolveError | undefined;
    try {
      store.upsert({ name: 'x1', address: '192.0.2.11', aliases: ['web1'] });
    } catch (e) {
      err = e as HostResolveError;
    }
    expect(err).toBeInstanceOf(HostResolveError);
    expect(err!.detail).toMatchObject({ requested: 'x1', takenBy: 'web1', identifier: 'web1' });
    expect(store.get('x1')).toBeUndefined();
  });

  it('refuses to merge a differently-named entry onto an address owned by another entry (DHCP recycle), facts intact', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'server-b', address: '192.0.2.99', mac: 'AA:BB:CC:DD:EE:FF', hostname: 'old-box' });
    let err: HostResolveError | undefined;
    try {
      store.upsert({ name: 'x1', address: '192.0.2.99' });
    } catch (e) {
      err = e as HostResolveError;
    }
    expect(err).toBeInstanceOf(HostResolveError);
    // The refusal discloses who owns the address - the "already known as" half
    // of the fix, so stale mac/hostname facts can never ride onto a new entry.
    expect(err!.message).toContain('server-b');
    const b = store.get('server-b') as HostEntry;
    expect(b.mac).toBe('AA:BB:CC:DD:EE:FF');
    expect(b.hostname).toBe('old-box');
    expect(store.get('x1')).toBeUndefined();
  });

  it('still merges same-entry updates, including an address-only patch that resolves to the entry itself', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'msi', address: '10.0.0.5' });
    const m = store.upsert({ name: 'msi', address: '10.0.0.5', description: 'updated' });
    expect(m.description).toBe('updated');
    // The address-only form (resolve() records credentials this way) must keep
    // working: it finds the owning entry and patches it, no collision.
    store.upsert({ address: '10.0.0.5', ssh: { user: 'op' } });
    expect(store.get('msi')?.ssh?.user).toBe('op');
    expect(store.get('msi')?.name).toBe('msi');
  });

  it('seedFromConfig skips (and reports) a config host whose keys a runtime entry already owns', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'runtime-box', address: '192.0.2.77' });
    const errs: string[] = [];
    const origErr = console.error;
    console.error = (msg?: unknown) => {
      errs.push(String(msg));
    };
    try {
      store.seedFromConfig([cfgHost('config-box', '192.0.2.77')]);
    } finally {
      console.error = origErr;
    }
    expect(store.get('config-box')).toBeUndefined();
    expect(store.get('runtime-box')?.address).toBe('192.0.2.77');
    expect(errs.some((m) => m.includes('config-box'))).toBe(true);
  });

  it('toResolvedHost carries the DEFAULT usage for an unclassified entry (no fail-open hole)', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'bare', address: '192.0.2.30' });
    const host = toResolvedHost(store.get('bare') as HostEntry);
    // A consumer testing `h.usage === 'production'` must see the default the
    // rest of the code applies, not undefined - an unclassified machine must
    // never read as non-production. The unset-ness stays visible via the flag.
    expect(host.usage).toBe('production');
    expect(host.usageDeclared).toBe(false);
  });

  it('names the real gap for an IPv6 literal instead of "cannot parse"', () => {
    const store = new HostStore(path, { now });
    expect(() => store.resolve('fd00::1')).toThrow(/IPv6 literals .* are not supported/);
  });

  // STORE-1r: hostname/lanIp/mac are OBSERVED facts, measured against the
  // machine that answered at the entry's address. An address change re-points
  // the entry - possibly at a different machine - so those facts cannot ride
  // along silently: a stale mac steers a WoL wake at the wrong NIC, and the
  // status surfaces would present old-target measurements as current facts.
  it('drops observed facts measured at the old address when the address changes', () => {
    const store = new HostStore(path, { now });
    store.upsert({
      name: 'box',
      address: '192.0.2.10',
      os: 'linux',
      mac: 'AA:BB:CC:DD:EE:FF',
      hostname: 'old-box',
      lanIp: '192.0.2.10',
      description: 'note',
      usage: 'development',
    });
    const moved = store.upsert({ name: 'box', address: '192.0.2.11' });
    expect(moved.address).toBe('192.0.2.11');
    expect(moved.mac).toBeUndefined();
    expect(moved.hostname).toBeUndefined();
    expect(moved.lanIp).toBeUndefined();
    // Operator-declared fields are not measured-at-an-address facts: they stay.
    expect(moved.os).toBe('linux');
    expect(moved.description).toBe('note');
    expect(moved.usage).toBe('development');
  });

  it('keeps an observed fact the patch itself re-supplies across an address change', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'box', address: '192.0.2.10', mac: 'AA:BB:CC:DD:EE:FF' });
    const moved = store.upsert({ name: 'box', address: '192.0.2.11', mac: '11:22:33:44:55:66' });
    expect(moved.mac).toBe('11:22:33:44:55:66');
  });

  it('treats a same-address update (including a case-only rewrite) as no address change', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'box', address: 'box-1.local', mac: 'AA:BB:CC:DD:EE:FF', hostname: 'b' });
    const same = store.upsert({ name: 'box', address: 'box-1.local', description: 'x' });
    expect(same.mac).toBe('AA:BB:CC:DD:EE:FF');
    expect(same.hostname).toBe('b');
    const caseOnly = store.upsert({ name: 'box', address: 'BOX-1.LOCAL' });
    expect(caseOnly.mac).toBe('AA:BB:CC:DD:EE:FF');
  });

  it('retires old-address facts through seedFromConfig too, and says so on stderr', () => {
    const store = new HostStore(path, { now });
    store.upsert({ name: 'n1', address: '192.0.2.10', mac: 'AA:BB:CC:DD:EE:FF', hostname: 'old' });
    const errs: string[] = [];
    const origErr = console.error;
    console.error = (msg?: unknown) => {
      errs.push(String(msg));
    };
    try {
      store.seedFromConfig([cfgHost('n1', '192.0.2.11')]);
    } finally {
      console.error = origErr;
    }
    const e = store.get('n1') as HostEntry;
    expect(e.address).toBe('192.0.2.11');
    expect(e.mac).toBeUndefined();
    expect(e.hostname).toBeUndefined();
    // The seed path has no tool result to speak through, so the drop must be
    // visible in the server log, naming both addresses.
    expect(errs.some((m) => m.includes('n1') && m.includes('192.0.2.10') && m.includes('192.0.2.11'))).toBe(true);
  });

  it('refuses addresses that a future CLI consumer could mistake for flags (defense-in-depth)', () => {
    // Cycle-8 #2: inert today (only the guarded net (action "probe") ping consumes an
    // address as a CLI arg) but an address is free-form store data; refusing
    // flag-shaped values at the door keeps a future shelling-out consumer safe.
    const store = new HostStore(path, { now });
    for (const bad of ['-rf', '-h', '.hidden', 'a b', 'a;b', 'a|b']) {
      expect(() => store.upsert({ name: `x${bad}`, address: bad })).toThrow(HostResolveError);
    }
    expect(store.all()).toHaveLength(0);
    // The auto-create path (resolve of an unknown reference) hits the same door.
    expect(() => store.resolve('-rf')).toThrow(HostResolveError);
    store.upsert({ name: 'ok-box', address: 'ok-box.example.com' });
    expect(store.get('ok-box')?.address).toBe('ok-box.example.com');
  });
});


// STORE-1r at the tool boundary: an address change must drop the observed
// facts measured at the old address AND say so in the result. The store-level
// drop alone would leave the operator with a silently thinner entry; the tool
// result is where remember callers look.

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
      throw new Error('stub ssh must not be called by host_registry');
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

describe('remember address change (STORE-1r)', () => {
  it('drops observed facts from the old address and reports the drop in the result', async () => {
    await tools
      .get('host_registry')!
      .cb({ args: { action: 'remember', name: 'box', address: '192.0.2.10', mac: 'AA:BB:CC:DD:EE:FF', hostname: 'old-box', lanIp: '192.0.2.10' } });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.11'  } });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toMatch(/address changed 192\.0\.2\.10 -> 192\.0\.2\.11/);
    expect(text(r)).toMatch(/dropped/);
    expect(text(r)).toMatch(/hostname, lanIp, mac/);
    expect(r.structuredContent?.droppedObservedFacts).toEqual(['hostname', 'lanIp', 'mac']);
    // The dropped facts are gone from the registry surface too, not just the result.
    const list = await tools.get('host_registry')!.cb({ args: { action: 'list' } });
    const hosts = list.structuredContent?.hosts as Array<Record<string, unknown>> | undefined;
    expect(hosts?.[0]?.mac).toBeNull();
    expect(hosts?.[0]?.hostname).toBeNull();
    expect(hosts?.[0]?.lanIp).toBeNull();
  });

  it('keeps observed facts on an update that does not change the address', async () => {
    await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.10', mac: 'AA:BB:CC:DD:EE:FF'  } });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', description: 'still here'  } });
    expect(text(r)).not.toMatch(/address changed/);
    expect(r.structuredContent?.droppedObservedFacts).toEqual([]);
    const list = await tools.get('host_registry')!.cb({ args: { action: 'list' } });
    const hosts = list.structuredContent?.hosts as Array<Record<string, unknown>> | undefined;
    expect(hosts?.[0]?.mac).toBe('AA:BB:CC:DD:EE:FF');
  });

  it('reports an address change even when no observed facts existed to drop', async () => {
    await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.10'  } });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'box', address: '192.0.2.11'  } });
    expect(text(r)).toMatch(/address changed 192\.0\.2\.10 -> 192\.0\.2\.11/);
    expect(r.structuredContent?.droppedObservedFacts).toEqual([]);
  });
});


// Tool-level proof that the operator classification (description + usage) reaches
// the surfaces an assistant reads before it acts. registerTools is driven against a
// fake server that captures callbacks, with the host store pointed at a temp file;
// the ssh stub throws if anything dials, which also proves the registry stays offline.




describe('host classification through the tools', () => {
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
        throw new Error('stub ssh must not be called by host_registry');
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

  it('remember stores the description and usage and echoes both', async () => {
    const r = await tools.get('host_registry')!.cb({
      args: {
        action: 'remember',
        name: 'devbox',
        address: '192.0.2.30',
        os: 'linux',
        description: 'Development Linux Server (Vulkan)',
        usage: 'development',
      },
    });
    expect(text(r)).toContain('Development Linux Server (Vulkan)');
    expect(text(r)).toContain('usage=development');
    expect(r.structuredContent?.classification).toEqual({ usage: 'development', explicit: true });
  });

  it('lists the classification, and marks the assumed default instead of hiding it', async () => {
    await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'devbox', address: '192.0.2.30', usage: 'development', description: 'Development Linux Inference Server (CUDA)'  } });
    await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'mystery', address: '192.0.2.31'  } });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'list' } });
    const out = text(r);
    expect(out).toMatch(/devbox .*usage=development "Development Linux Inference Server \(CUDA\)"/);
    // The unclassified box reads as production AND is flagged as never classified.
    expect(out).toMatch(/mystery .*usage=production\*/);
    expect(out).toMatch(/usage UNSET for: mystery/);
    expect(r.structuredContent?.usageUndeclared).toEqual(['mystery']);
  });

  it('keeps the classification through an unrelated update', async () => {
    await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'laptop', address: '192.0.2.32', description: 'Development Windows Test Workstation', usage: 'development'  } });
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'laptop', mac: 'AA-BB-CC-DD-EE-FF'  } });
    expect(text(r)).toContain('usage=development');
    expect(text(r)).toContain('Development Windows Test Workstation');
  });

  it('refuses a usage outside the vocabulary instead of storing a false classification', async () => {
    // Direct-cb note: this bypasses the SDK zod layer on purpose — it is the
    // handler's own guard that decides what can be STORED, and a half-classified
    // box is more dangerous than an unclassified one.
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'oops', address: '192.0.2.33', usage: 'prod-ish'  } });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/usage must be one of production, development, workstation/);
    expect(r.structuredContent?.hint).toContain('does not guess');
    expect(text(await tools.get('host_registry')!.cb({ args: { action: 'list' } }))).toContain('no hosts known yet');
  });

  it('refuses an over-cap description instead of silently truncating the operator’s words', async () => {
    const r = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'long', address: '192.0.2.34', description: 'x'.repeat(300)  } });
    expect(r.isError).toBe(true);
    expect(text(r)).toMatch(/at most 240 characters \(got 300\)/);
    expect(text(await tools.get('host_registry')!.cb({ args: { action: 'list' } }))).toContain('no hosts known yet');
  });
});


// Cycle-2 F-2: an inline config `password` is accepted by the schema and
// promised by the README, and ssh.ts consumes host.ssh.password at connect
// time (ssh.ts openConnection/probe) — but the store stays refs-only, so the
// password must be re-attached at resolve time (config-only resolution, never
// through hosts.json). These tests pin both halves of that contract: the
// transport SEEES the password, and the disk NEVER does.

const INLINE_PW = 'inline-fixture-not-a-real-secret';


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

describe('config inline password reaches the transport without touching the store', () => {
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
    rmSync(dir!, { recursive: true, force: true });
  });

  it('delivers ssh.password to the resolved host at call time', async () => {
    const r = await tools.get('exec')!.cb({ host: 'pwbox', command: 'echo fixture' });
    expect(r.isError).toBeFalsy();
    expect(calls).toHaveLength(1);
    expect(passwordOf(calls[0].host)).toBe(INLINE_PW);
  });

  it('never writes the inline password into hosts.json, before or after a call', async () => {
    // The seed itself is refs-only (seedFromConfig copies user/port/keyPath/
    // passwordEnv and nothing else); prove it stays that way after a call too.
    expect(readFileSync(join(dir!, 'hosts.json'), 'utf8')).not.toContain(INLINE_PW);
    await tools.get('exec')!.cb({ host: 'pwbox', command: 'echo fixture' });
    expect(readFileSync(join(dir!, 'hosts.json'), 'utf8')).not.toContain(INLINE_PW);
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

// D6 refusal guards, pinned as tests:
//  * F5 - rdp_input screenshot / adb_screen screencap / adb_files pull must
//    refuse an existing local destination unless overwrite:true (file_transfer
//    download's contract), and the refusal must leave the existing bytes untouched.
//  * F6 - net (action "probe") and host_registry (remember) must reject a leading-dash address as
//    BAD_ARGS before anything spawns or stores it.
// Pattern follows test/net-probe-shape.test.ts: a fake MCP server captures
// registerTool(name, {description, inputSchema}, cb) so handlers are invoked
// directly. netprobe's ping/probeTcp are mocked - no packet is sent.

const netprobe = vi.hoisted(() => ({ ping: vi.fn(), probeTcp: vi.fn() }));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  return { ...orig, ping: netprobe.ping, probeTcp: netprobe.probeTcp };
});

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

// The overwrite field lives at the top level of a raw-shape tool, or inside a
// discriminated-union branch of a merged action tool ({description, args}).
function overwriteFieldOf(schema: unknown): { parse: (v: unknown) => unknown } {
  const s = schema as { shape?: Record<string, unknown> };
  if (s.shape && 'args' in s.shape) {
    const args = s.shape.args as { options?: unknown; _zod?: { def?: { options?: unknown } } };
    const options = (args.options ?? args._zod?.def?.options) as Array<{ shape?: Record<string, unknown> }> | undefined;
    for (const opt of options ?? []) {
      const f = opt.shape?.overwrite as { parse: (v: unknown) => unknown } | undefined;
      if (f) return f;
    }
    throw new Error('no union branch carries an overwrite field');
  }
  return (schema as { overwrite: { parse: (v: unknown) => unknown } }).overwrite;
}

describe('D6 refusal guards', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

  beforeEach(() => {
    netprobe.ping.mockReset();
    netprobe.probeTcp.mockReset();
    dir = mkdtempSync(join(tmpdir(), 'ctl-d6-guards-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    const hostsPath = join(dir, 'hosts.json');
    process.env.CONTROL_MCP_HOSTS_PATH = hostsPath;
    // A registered host so rdp_input's screenshot requireHost passes and the
    // test exercises the overwrite guard, not host resolution.
    new HostStore(hostsPath).upsert({ name: 'testbox', address: '192.0.2.10' });
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: any, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the guard test');
    }) as unknown as SshTransport;
    registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  const overwriteCases: Array<{ tool: string; build: (target: string) => Record<string, any>; pathArg: string }> = [
    { tool: 'rdp_input', build: (t) => ({ args: { action: 'screenshot', host: 'testbox', outputPath: t } }), pathArg: 'outputPath' },
    // Merged action tools: the payload nests under args (lead ruling); the
    // overwrite guard lives on the action member's schema.
    { tool: 'adb_screen', build: (t) => ({ args: { action: 'screencap', serial: 'EMU', outputPath: t } }), pathArg: 'outputPath' },
    { tool: 'adb_files', build: (t) => ({ args: { action: 'pull', serial: 'EMU', remotePath: '/sdcard/x', localPath: t } }), pathArg: 'localPath' },
  ];
  for (const c of overwriteCases) {
    it(`${c.tool} refuses an existing destination with BAD_ARGS and leaves the bytes untouched`, async () => {
      const target = join(dir, 'target.bin');
      writeFileSync(target, 'PRE-EXISTING');
      const res = await tools.get(c.tool)!.cb(c.build(target));
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(res.structuredContent.message).toContain('overwrite:true');
      expect(res.structuredContent.detail?.[c.pathArg]).toBe(target);
      expect(res.structuredContent.hint, 'the refusal carries an actionable hint').toBeTruthy();
      expect(readFileSync(target, 'utf8')).toBe('PRE-EXISTING');
    });

    it(`${c.tool} exposes overwrite as an optional boolean in the schema`, () => {
      const overwrite = overwriteFieldOf(tools.get(c.tool)!.inputSchema);
      expect(overwrite.parse(undefined)).toBeUndefined();
      expect(overwrite.parse(true)).toBe(true);
      expect(() => overwrite.parse('yes')).toThrow();
    });
  }

  describe('F6 leading-dash addresses', () => {
    it('net (action "probe") refuses a leading-dash address before probing (tcp)', async () => {
      const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'tcp', address: '-raw', port: 22 } });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(netprobe.probeTcp).not.toHaveBeenCalled();
    });

    it('net (action "probe") refuses a leading-dash address before probing (ping)', async () => {
      const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'ping', address: '-n' } });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(netprobe.ping).not.toHaveBeenCalled();
    });

    it('remember refuses a leading-dash address and stores nothing', async () => {
      const res = await tools.get('host_registry')!.cb({ args: { action: 'remember',  name: 'dashbox', address: '-flag'  } });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      const after = new HostStore(join(dir, 'hosts.json'));
      expect(after.get('dashbox')).toBeUndefined();
    });
  });
});
