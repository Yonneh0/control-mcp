// Provenance + state for control-mcp-managed SSH keys.
//
// Rules that make rotation scope provably safe:
//   * Keys control-mcp generates live ONLY under <keysRoot>/<hostName>/ —
//     keysRoot defaults to %APPDATA%\control-mcp\keys (CONTROL_MCP_KEYS_DIR
//     overrides it for tests).
//   * Rotation eligibility REQUIRES the host's resolved privateKeyPath to sit
//     under that host's keys directory. Anything else — LAN hosts' id_ai, a
//     stray key in ~/.ssh — can never be rotated, purged, or deleted by this
//     code, because every mutation path first checks this predicate.
//   * The registry records the lineage so old keys can be retired and purged
//     deliberately (30-day window), never implicitly.
//
// Wire-marker policy (decided here, needed by the injector and the purger):
//   * The base64 pubBlob is authoritative — purge matches on it, never on the
//     comment.
//   * An injected authorized_keys line keeps the key's ORIGINAL public comment
//     verbatim (blob + comment exactly as handed to ssh-keygen-style tooling);
//     the control-mcp rotation marker (`control-mcp-rotate@<host>`, see
//     rotateMarker) lives in the REGISTRY's `comment` field, not on the wire.
//     A marker on the wire would be advisory only and could be edited away;
//     the registry is ours, the wire line is the host's.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, sep } from 'node:path';
import { homedir } from 'node:os';
import { expandPath } from '../config/secrets.js';
import type { ResolvedHost } from '../hosts/store.js';

export const KEYS_DIR_ENV = 'CONTROL_MCP_KEYS_DIR';
/** Age (days) after which a registry-managed active key is rotated on connect. */
export const ROTATE_AFTER_DAYS = 7;
/** Days a retired key lingers (remote line still present) before purge. */
export const PURGE_AFTER_DAYS = 30;
export const DAY_MS = 24 * 60 * 60 * 1000;

export function defaultKeysRoot(): string {
  return (
    process.env[KEYS_DIR_ENV] ??
    join(process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'), 'control-mcp', 'keys')
  );
}

export type KeyStatus = 'active' | 'retired' | 'purged';

export interface KeyLineageEntry {
  /** Lineage id, e.g. "k001". Private key file = <hostDir>/<file>; public = <file>.pub. */
  file: string;
  /** Base64 wire blob (authorized_keys column 2) — the identity of the key. */
  pubBlob: string;
  /**
   * Registry-side marker for the key's provenance (e.g. "control-mcp-rotate@x1-sshd").
   * NOT written to the wire: injected authorized_keys lines keep the original
   * public comment; purge matches on pubBlob, which is authoritative.
   */
  comment: string;
  /** ISO 8601 creation/instantiation timestamp of this key material. */
  createdAt: string;
  status: KeyStatus;
  /** Epoch-ms bookkeeping for the retire → purge lifecycle (optional extras). */
  retiredAt?: number;
  purgeAt?: number;
  /** Set once the key is fully gone locally AND its remote line removed. */
  purgedAt?: number;
}

export interface KeyRegistry {
  version: 1;
  /** Host this registry governs (matches the keys directory name). */
  host: string;
  /**
   * Lineage id (e.g. "k001") of the entry whose private key "current" holds.
   * Matches a lineage entry by exact `file`, or by `file` with its extension
   * stripped ("k001" <-> "k001.ed25519").
   */
  active: string;
  lineage: KeyLineageEntry[];
}

export function hostKeysDir(hostName: string, root: string = defaultKeysRoot()): string {
  return join(root, hostName);
}

export function registryPath(hostName: string, root: string = defaultKeysRoot()): string {
  return join(hostKeysDir(hostName, root), 'registry.json');
}

/** The authorized_keys comment that marks control-mcp-generated lines. */
export function rotateMarker(hostName: string): string {
  return `control-mcp-rotate@${hostName}`;
}

const STATUSES: ReadonlySet<string> = new Set<KeyStatus>(['active', 'retired', 'purged']);

export function loadRegistry(hostName: string, root: string = defaultKeysRoot()): KeyRegistry | null {
  const p = registryPath(hostName, root);
  if (!existsSync(p)) return null;
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(p, 'utf8'));
  } catch (err) {
    throw new Error(`key registry at ${p} is not valid JSON: ${(err as Error).message}`);
  }
  const o = raw as Partial<KeyRegistry> | null;
  if (!o || typeof o !== 'object' || o.version !== 1 || typeof o.host !== 'string' || typeof o.active !== 'string' || !Array.isArray(o.lineage)) {
    throw new Error(`key registry at ${p} is malformed (expected {version:1, host, active, lineage[]})`);
  }
  const seen = new Set<string>();
  for (const e of o.lineage) {
    const en = e as Partial<KeyLineageEntry> | null;
    if (
      !en || typeof en.file !== 'string' || typeof en.pubBlob !== 'string' ||
      typeof en.comment !== 'string' || typeof en.createdAt !== 'string' ||
      typeof en.status !== 'string' || !STATUSES.has(en.status)
    ) {
      throw new Error(`key registry at ${p} has a malformed lineage entry (expected {file, pubBlob, comment, createdAt(ISO), status})`);
    }
    if (Number.isNaN(Date.parse(en.createdAt))) {
      throw new Error(`key registry at ${p}: lineage entry "${en.file}" has a non-ISO createdAt`);
    }
    // KEYS-2: the optional lifecycle timestamps are epoch-ms numbers (see
    // KeyLineageEntry) and drive purgeDue's `purgeAt < now` comparison. A
    // hand-edited non-number ("soon") would load, never compare, and let a
    // due key linger silently. Present must mean a finite number.
    for (const field of ['purgeAt', 'retiredAt', 'purgedAt'] as const) {
      const v = en[field];
      if (v !== undefined && (typeof v !== 'number' || !Number.isFinite(v))) {
        throw new Error(`key registry at ${p}: lineage entry "${en.file}" has a non-numeric ${field} (expected epoch-ms number)`);
      }
    }
    if (seen.has(en.file)) {
      throw new Error(`key registry at ${p}: duplicate lineage file "${en.file}"`);
    }
    seen.add(en.file);
  }
  return o as KeyRegistry;
}

export function saveRegistry(hostName: string, reg: KeyRegistry, root: string = defaultKeysRoot()): void {
  const dir = hostKeysDir(hostName, root);
  mkdirSync(dir, { recursive: true });
  const p = registryPath(hostName, root);
  // Same-directory tmp + rename: on NTFS the rename is atomic, so a crash
  // mid-write can never leave a half-written registry where readers look.
  const tmp = `${p}.tmp-${process.pid}-${Date.now()}`;
  writeFileSync(tmp, JSON.stringify(reg, null, 2) + '\n', 'utf8');
  renameSync(tmp, p);
}

export function activeEntry(reg: KeyRegistry): KeyLineageEntry | null {
  return (
    reg.lineage.find((e) => e.file === reg.active || e.file.replace(/\.[^.]+$/, '') === reg.active) ?? null
  );
}

function fold(p: string): string {
  return process.platform === 'win32' ? p.toLowerCase() : p;
}

/**
 * True iff expandedPrivateKeyPath lives strictly inside this host's keys dir:
 * prefix match (case-folded on Windows) AND no `..` segment escaping downward.
 * A path like <keys>\x1-sshd\..\..\elsewhere must NOT count as managed.
 */
export function isManagedKeyPath(
  hostName: string,
  expandedPrivateKeyPath: string,
  root: string = defaultKeysRoot(),
): boolean {
  const dir = fold(hostKeysDir(hostName, root)) + sep;
  const target = fold(expandedPrivateKeyPath);
  if (!target.startsWith(dir)) return false;
  const rest = target.slice(dir.length);
  if (rest.length === 0) return false;
  return !rest.split(/[\\/]/).some((seg) => seg === '..');
}

/**
 * Rotation eligibility: the host must point at a key inside its own keys dir.
 * Everything else (LAN hosts' id_ai, ~/.ssh leftovers) is permanently out of
 * scope — this predicate is the single gate every mutation path checks.
 */
export function isRotationManaged(host: Pick<ResolvedHost, 'name' | 'ssh'>, root?: string): boolean {
  const p = host.ssh.privateKeyPath;
  if (!p) return false;
  return isManagedKeyPath(host.name, expandPath(p), root);
}

/** Age of a key in ms (a future createdAt clamps to 0 — never negative). */
export function keyAgeMs(entry: Pick<KeyLineageEntry, 'createdAt'>, now: number = Date.now()): number {
  const t = Date.parse(entry.createdAt);
  if (Number.isNaN(t)) throw new Error(`keyAgeMs: createdAt is not a valid ISO 8601 timestamp: ${entry.createdAt}`);
  return Math.max(0, now - t);
}