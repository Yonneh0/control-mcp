// Sticky host registry: the runtime source of truth for "which machines exist".
//
// config.toml remains a *seed*: on startup its hosts are merged into the store,
// but after that the store owns membership. Machines enter it by being referenced
// (any host-scoped tool call, including `user@address:port` forms), by
// host_registry, or by the config seed; machines that answer drop out again
// 30 days after their last observed contact so the registry cannot rot into a
// phone book of dead boxes.
//
// Secrets policy: the store never holds secret values. Only references live
// here (privateKeyPath, passwordEnv names). A password passed at use time is
// never written back.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { homedir } from 'node:os';
import type { HostConfig } from '../config/schema.js';

export const HOSTS_PATH_ENV = 'CONTROL_MCP_HOSTS_PATH';
export const PRUNE_AFTER_DAYS = 30;
const DAY_MS = 24 * 60 * 60 * 1000;

export function defaultHostsPath(): string {
  return (
    process.env[HOSTS_PATH_ENV] ??
    join(process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'), 'control-mcp', 'hosts.json')
  );
}

export interface HostEntrySsh {
  port?: number;
  user?: string;
  privateKeyPath?: string;
  passwordEnv?: string;
}

/** What a machine is FOR, as the operator classified it. Carried on every status
 *  surface so an assistant reads it before it runs something destructive: it is
 *  the difference between "there is a dev box I can test on" and "I just stopped
 *  a production inference service". */
export const HOST_USAGES = ['production', 'development', 'workstation'] as const;
export type HostUsage = (typeof HOST_USAGES)[number];

/** The classification an UNCLASSIFIED host is treated as. Deliberately the most
 *  restrictive of the three: silence about a machine is not permission to reboot
 *  it. Readers say the default out loud (hostClassification) so an unset entry is
 *  never mistaken for a declared one. */
export const DEFAULT_HOST_USAGE: HostUsage = 'production';

/** Free-text operator note, capped so one hand-edited field cannot dominate a
 *  status line. */
export const HOST_DESCRIPTION_MAX = 240;

export function hostUsageOf(e: { usage?: HostUsage }): { usage: HostUsage; explicit: boolean } {
  return e.usage !== undefined ? { usage: e.usage, explicit: true } : { usage: DEFAULT_HOST_USAGE, explicit: false };
}

/** hostUsageOf for a RESOLVED host: toResolvedHost always carries the resolved
 *  usage, so unset-ness comes from the usageDeclared flag, not from absence. */
export function usageOfResolvedHost(h: { usage?: HostUsage; usageDeclared?: boolean }): { usage: HostUsage; explicit: boolean } {
  return { usage: h.usage ?? DEFAULT_HOST_USAGE, explicit: h.usageDeclared === true };
}

/** One classification line for tool text: description first, then the usage with
 *  its defaulted-ness visible. Accepts a HostEntry (unset = usage absent) or a
 *  ResolvedHost (which always carries the resolved usage plus usageDeclared). */
export function hostClassification(e: { usage?: HostUsage; usageDeclared?: boolean; description?: string }): string {
  const explicit = e.usageDeclared !== undefined ? e.usageDeclared : e.usage !== undefined;
  const usage = e.usage ?? DEFAULT_HOST_USAGE;
  const desc = e.description !== undefined && e.description !== '' ? e.description : 'no description recorded';
  return `${desc} — usage=${usage}${explicit ? '' : ` (UNSET: assumed ${DEFAULT_HOST_USAGE}; classify with host_registry)`}`;
}

export interface HostEntry {
  /** Canonical key; also the env-derivation base for secrets, like config names. */
  name: string;
  /** Case-insensitive alternates that resolve to this entry (incl. its addresses). */
  aliases: string[];
  address: string;
  alternateAddresses: string[];
  os?: 'windows' | 'linux';
  ssh?: HostEntrySsh;
  rdp?: { user?: string; port?: number; credentialTarget?: string; passwordEnv?: string };
  /** Observed facts, filled by probes; never asserted without measurement. */
  hostname?: string;
  lanIp?: string;
  mac?: string;
  /** Operator's own words about the machine. Mutable via host_registry. */
  description?: string;
  /** Operator's classification. Absent means DEFAULT_HOST_USAGE, never a guess. */
  usage?: HostUsage;
  firstSeen: number;
  /** Last time the machine answered anything (ssh, probe, or tool success). */
  lastSeen?: number;
  /** Last reachability probe, whatever the outcome. */
  lastProbe?: number;
  lastReachable?: boolean;
  /** Pinned entries are exempt from decay pruning; host_registry (remember/forget) manages them. */
  pinned?: boolean;
  /** Per-entry decay window in days; overrides the store-wide retention when set. */
  retentionDays?: number;
  source: 'config' | 'runtime' | 'tool';
}

/** `user@address:port` / `address:port` / `address` / bare name. */
export function parseHostRef(spec: string): { user?: string; address: string; port?: number } | null {
  const m = /^(?:([^@\s/]+)@)?([^:\s/@]+)(?::(\d{1,5}))?$/.exec(spec.trim());
  if (!m) return null;
  const port = m[3] ? Number.parseInt(m[3], 10) : undefined;
  if (port !== undefined && (port < 1 || port > 65535)) return null;
  return { user: m[1], address: m[2], port };
}

/** Names must stay env-var-derivable and shell-safe; sanitize what we auto-create. */
export function sanitizeHostName(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^[-]+|[-]+$/g, '');
  return cleaned.length > 0 ? cleaned.slice(0, 64) : 'host';
}

export interface HostStoreOptions {
  now?: () => number;
  pruneAfterDays?: number;
}

export class HostStore {
  readonly path: string;
  private entries = new Map<string, HostEntry>();
  private now: () => number;
  readonly pruneAfterDays: number;

  constructor(path: string, opts: HostStoreOptions = {}) {
    this.path = path;
    this.now = opts.now ?? Date.now;
    this.pruneAfterDays = opts.pruneAfterDays ?? PRUNE_AFTER_DAYS;
    this.load();
  }

  private key(name: string): string {
    return name.trim().toLowerCase();
  }

  load(): void {
    this.entries.clear();
    if (!existsSync(this.path)) return;
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(this.path, 'utf8'));
    } catch {
      // A corrupt store must not brick the server; start empty and report below.
      console.error(`control-mcp: hosts store at ${this.path} is unreadable/invalid; starting empty.`);
      return;
    }
    const list = Array.isArray(raw) ? raw : Array.isArray((raw as { hosts?: unknown } | null)?.hosts) ? ((raw as { hosts: unknown[] }).hosts) : [];
    for (const item of list) {
      const entry = this.normalize(item);
      if (entry) this.entries.set(this.key(entry.name), entry);
    }
    this.prune();
  }

  private normalize(item: unknown): HostEntry | null {
    if (typeof item !== 'object' || item === null) return null;
    const o = item as Record<string, unknown>;
    const name = typeof o.name === 'string' ? o.name.trim() : '';
    const address = typeof o.address === 'string' ? o.address.trim() : '';
    if (!name || !address) return null;
    const strArray = (v: unknown): string[] =>
      Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : [];
    const ssh = typeof o.ssh === 'object' && o.ssh !== null ? (o.ssh as Record<string, unknown>) : undefined;
    const rdp = typeof o.rdp === 'object' && o.rdp !== null ? (o.rdp as Record<string, unknown>) : undefined;
    const num = (v: unknown): number | undefined => (typeof v === 'number' && Number.isFinite(v) ? v : undefined);
    const str = (v: unknown): string | undefined => (typeof v === 'string' && v.length > 0 ? v : undefined);
    return {
      name,
      aliases: strArray(o.aliases),
      address,
      alternateAddresses: strArray(o.alternateAddresses),
      os: o.os === 'windows' || o.os === 'linux' ? o.os : undefined,
      ssh: ssh
        ? {
            port: num(ssh.port),
            user: str(ssh.user),
            privateKeyPath: str(ssh.privateKeyPath),
            // Secret VALUES are never stored, even if a hand-edited file has
            // one; passwordEnv is only a reference (an env var name), like rdp's.
            passwordEnv: str(ssh.passwordEnv),
          }
        : undefined,
      rdp: rdp
        ? { user: str(rdp.user), port: num(rdp.port), credentialTarget: str(rdp.credentialTarget), passwordEnv: str(rdp.passwordEnv) }
        : undefined,
      hostname: str(o.hostname),
      lanIp: str(o.lanIp),
      mac: str(o.mac),
      description: (() => {
        // Bounded on read as well as at the tool boundary: these strings are
        // echoed into every status surface an agent reads, so a hand-edited
        // megabyte must not become a context flood. Truncation is marked, not hidden.
        const d = str(o.description);
        if (d === undefined) return undefined;
        return d.length > HOST_DESCRIPTION_MAX ? `${d.slice(0, HOST_DESCRIPTION_MAX - 1)}…` : d;
      })(),
      // An invalid hand-edited usage degrades to UNSET — the most restrictive
      // reading — rather than being trusted or silently rewritten to something else.
      usage: HOST_USAGES.includes(o.usage as HostUsage) ? (o.usage as HostUsage) : undefined,
      firstSeen: num(o.firstSeen) ?? this.now(),
      lastSeen: num(o.lastSeen),
      lastProbe: num(o.lastProbe),
      lastReachable: typeof o.lastReachable === 'boolean' ? o.lastReachable : undefined,
      pinned: typeof o.pinned === 'boolean' ? o.pinned : undefined,
      retentionDays: (() => {
        const r = num(o.retentionDays);
        return r !== undefined && r > 0 ? Math.floor(r) : undefined;
      })(),
      source: o.source === 'config' || o.source === 'runtime' || o.source === 'tool' ? o.source : 'tool',
    };
  }

  save(): void {
    const hosts = [...this.entries.values()].sort((a, b) => a.name.localeCompare(b.name));
    const dir = dirname(this.path);
    if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
    const tmp = `${this.path}.tmp-${process.pid}-${Date.now()}`;
    writeFileSync(tmp, JSON.stringify({ version: 1, hosts }, null, 2) + '\n', 'utf8');
    renameSync(tmp, this.path);
  }

  all(): HostEntry[] {
    return [...this.entries.values()].sort((a, b) => a.name.localeCompare(b.name));
  }

  get(spec?: string): HostEntry | undefined {
    if (spec === undefined) return undefined;
    const want = this.key(spec);
    for (const e of this.entries.values()) {
      if (this.key(e.name) === want) return e;
      if (e.aliases.some((a) => this.key(a) === want)) return e;
      if (this.key(e.address) === want) return e;
      if (e.alternateAddresses.some((a) => this.key(a) === want)) return e;
    }
    return undefined;
  }

  /** Create or update; returns the stored entry. `patch` merges (ssh sub-objects too). */
  upsert(patch: Partial<HostEntry> & { name?: string; address?: string }): HostEntry {
    // Cross-entry uniqueness (STORE-2): every identifier this patch claims -
    // name, address, aliases, alternate addresses - must not already resolve to
    // a DIFFERENT entry. get() is a case-insensitive linear scan over
    // name/aliases/address/alternates, so a patch addressing "MSI" finds the
    // entry NAMED "msi" (the lead's live repro: it merged there, dropped the
    // requested name, and rewrote the owner's address to the hostname). The
    // config path refuses this at load (schema.ts superRefine); the runtime
    // path mirrors it and names both entries instead of silently picking one.
    const targetName = patch.name?.trim() ?? '';
    if (targetName !== '') {
      const claimed = [targetName];
      if (patch.address !== undefined) claimed.push(patch.address.trim());
      for (const a of patch.aliases ?? []) claimed.push(a.trim());
      for (const a of patch.alternateAddresses ?? []) claimed.push(a.trim());
      for (const id of claimed) {
        if (id === '') continue;
        const found = this.get(id);
        if (found !== undefined && this.key(found.name) !== this.key(targetName)) {
          throw new HostResolveError(
            'BAD_ARGS',
            `cannot register "${targetName}": the identifier "${id}" is already claimed by entry "${found.name}" (address ${found.address}). A name, alias, or address must resolve to exactly one entry - update "${found.name}" by name, or remove it first, before claiming "${id}" for "${targetName}".`,
            { requested: targetName, takenBy: found.name, identifier: id },
          );
        }
      }
    }
    // DEFENSE-IN-DEPTH (cycle-8 #2): an address is a hostname or dotted quad
    // and nothing else. Today the only consumer that passes one to a CLI is the
    // guarded net (action "probe") ping, so a leading-dash value is inert - but an address
    // is free-form store data, and a future consumer that shells out with it
    // would inherit argument injection. Refuse at the door: first character
    // alphanumeric, remainder letters/digits/dot/underscore/hyphen.
    const incomingAddress = patch.address?.trim();
    if (incomingAddress !== undefined && incomingAddress !== '' && !/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(incomingAddress)) {
      throw new HostResolveError(
        'BAD_ARGS',
        `address "${incomingAddress}" is not a valid hostname or dotted address: the first character must be alphanumeric and the rest must be letters, digits, dots, underscores, or hyphens. Addresses starting with "-" or "." are refused so no consumer can mistake them for a flag or option.`,
        { address: incomingAddress },
      );
    }
    const existing =
      (patch.name ? this.get(patch.name) : undefined) ?? (patch.address ? this.get(patch.address) : undefined);
    const name = existing?.name ?? patch.name?.trim() ?? '';
    if (!name) throw new Error('upsert needs a name or an address that resolves to a known entry');
    const base: HostEntry =
      this.entries.get(this.key(name)) ??
      {
        name,
        aliases: [],
        address: (patch.address ?? '').trim(),
        alternateAddresses: [],
        firstSeen: this.now(),
        source: 'runtime',
      };
    // STORE-1r: an address change re-points the entry - possibly at a DIFFERENT
    // machine. hostname/lanIp/mac are observed facts measured against the
    // machine that answered at the OLD address (see the field comments: "never
    // asserted without measurement"), so carrying them across an identity
    // change would report old-target measurements as current facts - and a
    // stale mac steers a WoL wake at the wrong NIC (the power tool's cycle
    // wake path reads h.mac). The "do not clobber with undefined" rule below protects
    // facts across updates that say nothing about identity; an address change
    // DOES say something about identity. So: drop the three observed facts
    // unless the patch itself re-supplies them (the operator is re-recording
    // them now), and say so on stderr - which also covers the config-seed
    // path, where no tool result exists to carry the disclosure.
    const nextAddress = (patch.address ?? '').trim() || base.address;
    const addressChanged =
      this.entries.has(this.key(name)) && patch.address !== undefined && nextAddress.toLowerCase() !== base.address.toLowerCase();
    const observedFacts = ['hostname', 'lanIp', 'mac'] as const;
    const droppedFacts = addressChanged ? observedFacts.filter((f) => patch[f] === undefined && base[f] !== undefined) : [];
    const merged: HostEntry = {
      ...base,
      ...patch,
      name,
      address: nextAddress,
      aliases: [...new Set([...base.aliases, ...(patch.aliases ?? [])])],
      alternateAddresses: [...new Set([...base.alternateAddresses, ...(patch.alternateAddresses ?? [])])],
      ssh: { ...base.ssh, ...patch.ssh },
      source: patch.source ?? base.source,
      // Explicit "do not clobber with undefined" for every optional field: an
      // update that omits one must keep what was there before - except the
      // observed facts on an address change, handled above.
      os: patch.os !== undefined ? patch.os : base.os,
      rdp: patch.rdp !== undefined ? patch.rdp : base.rdp,
      hostname: patch.hostname !== undefined ? patch.hostname : addressChanged ? undefined : base.hostname,
      lanIp: patch.lanIp !== undefined ? patch.lanIp : addressChanged ? undefined : base.lanIp,
      mac: patch.mac !== undefined ? patch.mac : addressChanged ? undefined : base.mac,
      description: patch.description !== undefined ? patch.description : base.description,
      usage: patch.usage !== undefined ? patch.usage : base.usage,
      pinned: patch.pinned !== undefined ? patch.pinned : base.pinned,
      retentionDays: patch.retentionDays !== undefined ? patch.retentionDays : base.retentionDays,
    };
    if (droppedFacts.length > 0) {
      console.error(
        `control-mcp: host "${name}" changed address (${base.address} -> ${merged.address}); observed fact(s) ${droppedFacts.join(', ')} were measured at the old address and dropped - re-record them if still accurate (host_registry action "remember" on the tool path).`,
      );
    }
    if (!merged.firstSeen) merged.firstSeen = this.now();
    this.entries.set(this.key(name), merged);
    return merged;
  }

  /** Record that the machine (un)answered: updates probe bookkeeping only. */
  touch(name: string, reachable: boolean): void {
    const cur = this.entries.get(this.key(name));
    if (!cur) return;
    cur.lastProbe = this.now();
    cur.lastReachable = reachable;
    if (reachable) cur.lastSeen = this.now();
  }

  remove(name: string): boolean {
    const key = this.key(name);
    if (!this.entries.has(key)) return false;
    this.entries.delete(key);
    return true;
  }

  /**
   * Drop entries untouched for longer than their retention window. Pinned
   * entries are exempt; an entry's own retentionDays overrides the store-wide
   * window. Returns the removed names.
   */
  prune(days: number = this.pruneAfterDays): string[] {
    const removed: string[] = [];
    for (const [key, e] of this.entries) {
      if (e.pinned) continue;
      const window = e.retentionDays ?? days;
      const cutoff = this.now() - window * DAY_MS;
      const last = e.lastSeen ?? e.lastProbe ?? e.firstSeen;
      if (last < cutoff) {
        this.entries.delete(key);
        removed.push(e.name);
      }
    }
    return removed;
  }

  /**
   * Resolve a host reference to a stored entry, creating one when the reference
   * is a bare address (the sticky path: referencing a machine is what puts it
   * in the registry). `user@address[:port]` also records the user/port on the
   * entry so the next bare-address call works without credentials again.
   * Never stores secret values — only references.
   */
  resolve(spec?: string, defaultName?: string): HostEntry {
    if (spec === undefined || spec.trim() === '') {
      if (defaultName) {
        const known = this.get(defaultName);
        if (known) return known;
      }
      const all = this.all();
      if (all.length === 1) return all[0];
      throw new HostResolveError(
        'BAD_ARGS',
        all.length === 0
          ? 'no hosts are known: reference one by address (host="user@192.0.2.10" or host_registry), or seed config.toml'
          : `host is ambiguous: ${all.length} known entries (${all.map((e) => e.name).join(', ')}); pass host= or set defaultHost in config`,
        { knownHosts: all.map((e) => e.name) },
      );
    }
    const parsed = parseHostRef(spec);
    if (!parsed) {
      const v6ish = spec.includes(':') && /^\[?[0-9A-Fa-f:]+\]?$/.test(spec.trim());
      throw new HostResolveError(
        'BAD_ARGS',
        v6ish
          ? `cannot parse host reference "${spec}": IPv6 literals (bracketed or bare) are not supported yet - bracketed-v6 is a backlog feature; use a hostname, an IPv4/dotted address, or user@address[:port]`
          : `cannot parse host reference "${spec}"; expected name, address, or user@address[:port]`,
        { spec },
      );
    }
    let entry = this.get(spec) ?? this.get(parsed.address);
    if (!entry) {
      if (!HOSTLIKE.test(parsed.address)) {
        throw new HostResolveError('BAD_ARGS', `cannot parse host reference "${spec}"; expected name, address, or user@address[:port]`, { spec });
      }
      entry = this.upsert({ name: sanitizeHostName(parsed.address), address: parsed.address, source: 'runtime' });
    }
    if (parsed.user || parsed.port) {
      const ssh: HostEntrySsh = {};
      if (parsed.user) ssh.user = parsed.user;
      if (parsed.port) ssh.port = parsed.port;
      entry = this.upsert({ name: entry.name, ssh });
    }
    return entry;
  }

  /** Merge config.toml hosts into the store without clobbering runtime facts. */
  seedFromConfig(hosts: readonly HostConfig[]): void {
    for (const h of hosts) {
      const existing = this.get(h.name) ?? this.get(h.address);
      // Only declare keys that are actually present: merging an explicit
      // `undefined` would erase a runtime-recorded value (and an imputed
      // schema default would erase it even harder).
      const sshPatch: HostEntrySsh = { user: h.ssh.user };
      if (h.ssh.port !== undefined) sshPatch.port = h.ssh.port;
      if (h.ssh.privateKeyPath !== undefined) sshPatch.privateKeyPath = h.ssh.privateKeyPath;
      if (h.ssh.passwordEnv !== undefined) sshPatch.passwordEnv = h.ssh.passwordEnv;
      const patch: Partial<HostEntry> = {
        name: h.name,
        address: h.address,
        alternateAddresses: [...h.alternateAddresses],
        os: h.os,
        ssh: sshPatch,
      };
      if (h.rdp) {
        patch.rdp = {
          user: h.rdp.user,
          ...(h.rdp.port !== undefined ? { port: h.rdp.port } : {}),
          ...(h.rdp.credentialTarget ? { credentialTarget: h.rdp.credentialTarget } : {}),
          ...(h.rdp.passwordEnv ? { passwordEnv: h.rdp.passwordEnv } : {}),
        };
      }
      let entry: HostEntry;
      try {
        entry = this.upsert(patch);
      } catch (err) {
        // A config host that collides with a runtime entry (same name, address,
        // or alternate) must not brick startup: report it and skip; the runtime
        // entry keeps the key and the operator decides which side is stale.
        console.error(`control-mcp: config host "${h.name}" skipped at seed: ${err instanceof Error ? err.message : String(err)}`);
        continue;
      }
      entry.source = existing && existing.source !== 'config' ? existing.source : 'config';
      if (!existing) entry.firstSeen = this.now();
    }
  }
}

/** Resolution failures carry the tool error code the registry maps onto. */
export class HostResolveError extends Error {
  constructor(
    readonly code: 'BAD_ARGS',
    message: string,
    readonly detail?: Record<string, unknown>,
  ) {
    super(message);
    this.name = 'HostResolveError';
  }
}

/** Host-like pointer check applied after parseHostRef: a dotted quad or a
 *  bare hostname label. (The class also admits ':'/'-'/'_' but parseHostRef's
 *  address group excludes ':', so IPv6 literals — bracketed or bare — never
 *  reach this test; bracketed-v6 support is a backlog feature, not built.
 *  Cycle-2 audit F-T12-4: comment previously claimed "bracketed v6".) */
const HOSTLIKE = /^[A-Za-z0-9._:-]+$/;

/** What the transport layer accepts: a HostConfig whose os may still be unknown. */
export type ResolvedHost = Omit<HostConfig, 'os'> & {
  os: 'windows' | 'linux' | 'unknown';
  mac?: string;
  description?: string;
  usage?: HostUsage;
  /** True only when the STORED entry declared usage; false/absent = the default was applied. */
  usageDeclared?: boolean;
};

export function toResolvedHost(e: HostEntry): ResolvedHost {
  return {
    name: e.name,
    address: e.address,
    alternateAddresses: [...e.alternateAddresses],
    os: e.os ?? 'unknown',
    ssh: {
      port: e.ssh?.port ?? 22,
      user: e.ssh?.user ?? '',
      ...(e.ssh?.privateKeyPath ? { privateKeyPath: e.ssh.privateKeyPath } : {}),
      ...(e.ssh?.passwordEnv ? { passwordEnv: e.ssh.passwordEnv } : {}),
    },
    ...(e.rdp
      ? {
          rdp: {
            user: e.rdp.user ?? '',
            port: e.rdp.port ?? 3389,
            // RdpSchema defaults; the store keeps no resolution of its own.
            width: 1920,
            height: 1080,
            ...(e.rdp.credentialTarget ? { credentialTarget: e.rdp.credentialTarget } : {}),
            ...(e.rdp.passwordEnv ? { passwordEnv: e.rdp.passwordEnv } : {}),
          },
        }
      : {}),
    capabilities: { rdp: Boolean(e.rdp) },
    // The stored MAC rides through so a wake needs no human to retype it: the
    // store has always kept it, the resolver has always discarded it.
    ...(e.mac ? { mac: e.mac } : {}),
    // Classification rides through for the same reason: a tool that is about to
    // cut power must be able to see what the operator called this machine.
    ...(e.description ? { description: e.description } : {}),
    // ALWAYS carry the resolved usage: an unset entry means DEFAULT_HOST_USAGE
    // (production), and a consumer testing `h.usage === 'production'` must see
    // that default, not undefined - failing open for an unclassified machine is
    // how a production box loses its protection. Unset-ness stays visible via
    // usageDeclared where it is phrased (hostClassification, host_registry).
    usage: hostUsageOf(e).usage,
    usageDeclared: e.usage !== undefined,
  };
}