import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync, existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DAY_MS,
  activeEntry,
  hostKeysDir,
  isManagedKeyPath,
  isRotationManaged,
  keyAgeMs,
  loadRegistry,
  registryPath,
  rotateMarker,
  saveRegistry,
  type KeyRegistry,
} from '../src/keys/state.js';

function makeRegistry(overrides: Partial<KeyRegistry> = {}): KeyRegistry {
  return {
    version: 1,
    host: 'testbox',
    active: 'k001',
    lineage: [
      {
        file: 'k001.ed25519',
        pubBlob: 'AAAAC3NzaC1lZDI1NTE5AAAAIC+6WyyiRbYS71NQHRn3bKsF3QycpiKlgQuUbSKtWA7C',
        comment: 'control-mcp-rotate@testbox',
        createdAt: '2026-12-10T03:31:16-05:00',
        status: 'active',
      },
    ],
    ...overrides,
  };
}

describe('key registry persistence', () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), 'control-mcp-keys-'));
  });
  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  it('round-trips a registry through save/load', () => {
    const reg = makeRegistry();
    saveRegistry('testbox', reg, root);
    const loaded = loadRegistry('testbox', root);
    expect(loaded).toEqual(reg);
    // The file is real, at the expected path, and human-readable JSON.
    expect(existsSync(registryPath('testbox', root))).toBe(true);
    const raw = JSON.parse(readFileSync(registryPath('testbox', root), 'utf8')) as KeyRegistry;
    expect(raw.version).toBe(1);
    expect(raw.host).toBe('testbox');
    expect(raw.lineage[0].pubBlob).toBe(reg.lineage[0].pubBlob);
  });

  it('returns null when no registry exists yet', () => {
    expect(loadRegistry('never-saved', root)).toBeNull();
  });

  it('leaves no tmp files behind after save', () => {
    saveRegistry('testbox', makeRegistry(), root);
    const stray = readdirSync(hostKeysDir('testbox', root)).filter((f) => f.includes('.tmp-'));
    expect(stray).toEqual([]);
  });

  it('refuses malformed registries instead of guessing', () => {
    const dir = hostKeysDir('testbox', root);
    const write = (body: string): void => {
      rmSync(join(dir, 'registry.json'), { force: true });
      saveRegistry('testbox', makeRegistry(), root);
      writeFileSync(registryPath('testbox', root), body, 'utf8');
      loadRegistry('testbox', root); // the load must reject, not silently pass
    };
    expect(() => write('{ not json')).toThrow(/not valid JSON/);
    expect(() => write(JSON.stringify({ host: 'testbox', active: 'k001', lineage: [] }))).toThrow(/malformed/);
    expect(() =>
      write(
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [{ file: 'k001', pubBlob: 'x', comment: 'c', createdAt: 'not-a-date', status: 'active' }],
        }),
      ),
    ).toThrow(/non-ISO createdAt/);
    expect(() =>
      write(
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [{ file: 'k001', pubBlob: 'x', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'zombie' }],
        }),
      ),
    ).toThrow(/malformed/);
    expect(() =>
      write(
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [
            { file: 'k001', pubBlob: 'x', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'active' },
            { file: 'k001', pubBlob: 'y', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'retired' },
          ],
        }),
      ),
    ).toThrow(/duplicate lineage file/);
  });

  it('rejects a hand-edited non-numeric lifecycle timestamp instead of letting a key linger (KEYS-2)', () => {
    const write = (entry: Record<string, unknown>): void => {
      saveRegistry('testbox', makeRegistry(), root);
      writeFileSync(
        registryPath('testbox', root),
        JSON.stringify({
          version: 1,
          host: 'testbox',
          active: 'k001',
          lineage: [{ file: 'k001.ed25519', pubBlob: 'x', comment: 'c', createdAt: '2026-12-10T03:31:16-05:00', status: 'retired', ...entry }],
        }),
        'utf8',
      );
    };
    // The lifecycle timestamps are epoch-ms numbers; an unparseable one used
    // to load and never compare, so a due key lingered silently. Present
    // must mean a finite number.
    expect(() => { write({ purgeAt: 'soon' }); loadRegistry('testbox', root); }).toThrow(/non-numeric purgeAt/);
    expect(() => { write({ retiredAt: 'someday' }); loadRegistry('testbox', root); }).toThrow(/non-numeric retiredAt/);
    expect(() => { write({ purgedAt: 'not-a-date' }); loadRegistry('testbox', root); }).toThrow(/non-numeric purgedAt/);
    // Null is present-but-invalid: fail toward refusal, not toward silence.
    expect(() => { write({ purgeAt: null }); loadRegistry('testbox', root); }).toThrow(/non-numeric purgeAt/);
    // A finite epoch-ms number still loads (no over-refusal).
    write({ purgeAt: 1750000000000, retiredAt: 1746000000000 });
    const loaded = loadRegistry('testbox', root);
    expect(loaded?.lineage[0].purgeAt).toBe(1750000000000);
  });

  it('activeEntry resolves the active lineage entry (and null when it is gone)', () => {
    const reg = makeRegistry();
    expect(activeEntry(reg)?.file).toBe('k001.ed25519');
    reg.active = 'k999';
    expect(activeEntry(reg)).toBeNull();
  });
});

describe('isManagedKeyPath', () => {
  const root = 'R:/ctl/keys';
  const hostDir = join(root, 'testbox');

  it('accepts paths strictly inside the host keys dir', () => {
    expect(isManagedKeyPath('testbox', join(hostDir, 'k001.ed25519'), root)).toBe(true);
    expect(isManagedKeyPath('testbox', join(hostDir, 'sub', 'k001'), root)).toBe(true);
  });

  it('rejects the dir itself, sibling hosts, outside paths, and .. escapes', () => {
    expect(isManagedKeyPath('testbox', hostDir, root)).toBe(false);
    expect(isManagedKeyPath('testbox', join(root, 'other', 'k001'), root)).toBe(false);
    expect(isManagedKeyPath('testbox', 'C:/Windows/System32/config', root)).toBe(false);
    const escape = `${hostDir}${'\\'}..${'\\'}..${'\\'}Windows${'\\'}System32`;
    expect(isManagedKeyPath('testbox', escape, root)).toBe(false);
    const inDirEscape = `${hostDir}${'\\'}k001${'\\'}..${'\\'}..${'\\'}..${'\\'}elsewhere`;
    expect(isManagedKeyPath('testbox', inDirEscape, root)).toBe(false);
  });

  it('case-folds on Windows (path casing cannot escape the check)', () => {
    if (process.platform !== 'win32') {
      // posix paths are case-sensitive; a differently-cased path is simply not
      // the same path there.
      expect(isManagedKeyPath('testbox', 'R:/CTL/KEYS/TESTBOX/K001.ED25519', 'R:/ctl/keys')).toBe(false);
      return;
    }
    // join() yields backslashes on win32, matching what expandPath/resolve produce.
    expect(isManagedKeyPath('testbox', 'R:\\CTL\\KEYS\\TESTBOX\\K001.ED25519', 'R:/ctl/keys')).toBe(true);
    expect(isManagedKeyPath('testbox', 'r:\\ctl\\keys\\testbox\\k001.ed25519', 'R:/ctl/keys')).toBe(true);
  });
});

describe('isRotationManaged', () => {
  const root = join(tmpdir(), 'ctl-managed-root');

  it('is true only for a privateKeyPath inside the host keys dir', () => {
    const inside = join(root, 'testbox', 'current');
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u', privateKeyPath: inside } }, root)).toBe(true);
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u', privateKeyPath: join(root, 'other', 'current') } }, root)).toBe(false);
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u', privateKeyPath: '~/.ssh/id_ed25519' } }, root)).toBe(false);
    expect(isRotationManaged({ name: 'testbox', ssh: { user: 'u' } }, root)).toBe(false);
  });
});

describe('keyAgeMs / rotateMarker', () => {
  it('computes age from the ISO createdAt and clamps future dates to 0', () => {
    const now = Date.parse('2026-12-17T00:00:00Z');
    const old = keyAgeMs({ createdAt: '2026-12-10T00:00:00Z' }, now);
    expect(old).toBe(7 * DAY_MS);
    expect(keyAgeMs({ createdAt: '2027-01-01T00:00:00Z' }, now)).toBe(0);
    expect(() => keyAgeMs({ createdAt: 'garbage' }, now)).toThrow(/ISO 8601/);
  });

  it('formats the rotation marker per host', () => {
    expect(rotateMarker('x1-sshd')).toBe('control-mcp-rotate@x1-sshd');
  });
});