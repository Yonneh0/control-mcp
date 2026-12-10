import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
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
import type { HostConfig } from '../src/config/schema.js';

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
    // Cycle-8 #2: inert today (only the guarded net_probe ping consumes an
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