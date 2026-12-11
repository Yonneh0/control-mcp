// config.test.ts — the three config-tier suites merged into one file so the
// fast tier loads the config module graph once. Domains: schema (strict-field
// + host-name rules), loader (YAML parse, defaults, host resolution), secrets
// (env resolution, key file handling). Each domain keeps its verbatim bodies,
// including its own beforeEach/afterEach scopes (schema/loader have none).
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { fileURLToPath } from 'url';
import { homedir, tmpdir } from 'os';
import { isAbsolute, join, resolve, sep } from 'path';
import { ConfigError, parseConfigText, resolveDefaultHost, getHost } from '../../src/config/loader.js';
import { ConfigSchema, HostSchema } from '../../src/config/schema.js';
import type { ControlConfig, HostConfig } from '../../src/config/schema.js';
import { ControlError } from '../../src/errors.js';
import { describeSecret, expandPath, readPasswordFromEnv, requirePrivateKey } from '../../src/config/secrets.js';
import type { ResolvedSecret } from '../../src/config/secrets.js';

describe('config schema (from schema.test.ts)', () => {
const MIN_IN = {
  name: 'um780',
  address: '10.0.0.7',
  os: 'linux',
  ssh: { user: 'builder', privateKeyPath: '/home/builder/.ssh/id_ed25519' },
};

const MIN_OUT: HostConfig = {
  name: 'um780',
  address: '10.0.0.7',
  os: 'linux',
  ssh: { user: 'builder', privateKeyPath: '/home/builder/.ssh/id_ed25519' },
  alternateAddresses: [],
  capabilities: { rdp: false },
};

const MIN_CFG: ControlConfig = {
  hosts: [MIN_OUT],
  safety: { refuseSelfSevering: true },
};

const GHOST_DEFAULT_TOML = `defaultHost = "ghost"

[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
`;

// The first zod issue, joined the way the loader joins it. 'ACCEPTED' means the
// schema let the payload through, which is how a "this must parse" case reads.
function rejectedPath(fn: () => unknown): string {
  let failure: unknown;
  try {
    fn();
  } catch (caught) {
    failure = caught;
  }
  if (failure === undefined) {
    return 'ACCEPTED';
  }
  const issues = (failure as { issues?: unknown[] }).issues ?? [];
  const path = (issues[0] as { path?: unknown[] }).path ?? [];
  return path.map((part) => String(part)).join('.');
}

describe('HostSchema', () => {
  it('accepts a minimal host and leaves an omitted ssh port unspecified', () => {
    expect(HostSchema.parse(MIN_IN)).toEqual(MIN_OUT);
  });

  it('defaults alternateAddresses to the empty list and capabilities.rdp to false', () => {
    const host = HostSchema.parse(MIN_IN);
    expect(host.alternateAddresses).toEqual([]);
    expect(host.capabilities).toEqual({ rdp: false });
  });

  it('applies the rdp width/height defaults from a user-only rdp block and leaves the port unspecified', () => {
    const host = HostSchema.parse({ ...MIN_IN, rdp: { user: 'operator' } });
    expect(host.rdp).toEqual({ user: 'operator', width: 1920, height: 1080 });
  });

  it('treats the whole rdp block as optional', () => {
    expect(HostSchema.parse(MIN_IN).rdp).toBeUndefined();
  });

  it('accepts the optional ssh password next to a key', () => {
    const host = HostSchema.parse({ ...MIN_IN, ssh: { ...MIN_IN.ssh, password: 'rotate-monthly' } });
    expect(host.ssh.password).toBe('rotate-monthly');
    expect(host.ssh.port).toBeUndefined();
  });

  // privateKeyPath is no longer the required credential: any one of the three
  // satisfies the host, and the schema refuses only an ssh block with none.
  it('accepts an ssh block whose only credential is an environment variable', () => {
    const host = HostSchema.parse({
      ...MIN_IN,
      ssh: { user: 'builder', passwordEnv: 'CONTROL_MCP_PW_UM780' },
    });
    expect(host.ssh.passwordEnv).toBe('CONTROL_MCP_PW_UM780');
    expect(host.ssh.privateKeyPath).toBeUndefined();
    expect(host.ssh.port).toBeUndefined();
  });

  it('accepts an ssh block whose only credential is an inline password', () => {
    const host = HostSchema.parse({ ...MIN_IN, ssh: { user: 'builder', password: 'rotate-monthly' } });
    expect(host.ssh.password).toBe('rotate-monthly');
    expect(host.ssh.privateKeyPath).toBeUndefined();
  });

  // The passwordEnv rule is now SHARED between ssh and rdp (one PasswordEnvSchema),
  // so a lower-case value is rejected in the rdp block just as it is for ssh.
  it('refuses a lower-case passwordEnv in the rdp block, like ssh does', () => {
    expect(() => HostSchema.parse({ ...MIN_IN, rdp: { user: 'operator', passwordEnv: 'press_room_pw' } })).toThrow(/UPPER_SNAKE/);
  });

  it('accepts an UPPER_SNAKE passwordEnv in the rdp block and defaults the size', () => {
    const host = HostSchema.parse({ ...MIN_IN, rdp: { user: 'operator', passwordEnv: 'CONTROL_MCP_PW_PRESS_ROOM' } });
    expect(host.rdp?.passwordEnv).toBe('CONTROL_MCP_PW_PRESS_ROOM');
    expect(host.rdp?.width).toBe(1920);
  });

  it('keeps the rdp credential indirection fields', () => {
    const host = HostSchema.parse({
      ...MIN_IN,
      rdp: {
        user: 'operator',
        domain: 'CONTOSO',
        credentialTarget: 'TERMSRV/press-room',
        passwordEnv: 'CONTROL_MCP_PW_PRESS_ROOM',
      },
    });
    expect(host.rdp?.domain).toBe('CONTOSO');
    expect(host.rdp?.credentialTarget).toBe('TERMSRV/press-room');
    expect(host.rdp?.passwordEnv).toBe('CONTROL_MCP_PW_PRESS_ROOM');
    expect(host.rdp?.width).toBe(1920);
  });

  it('honours capabilities.rdp true and an empty capabilities block alike', () => {
    expect(HostSchema.parse({ ...MIN_IN, capabilities: { rdp: true } }).capabilities).toEqual({ rdp: true });
    // An empty block is not "no capability information": the nested default says
    // the same thing the outer default does.
    expect(HostSchema.parse({ ...MIN_IN, capabilities: {} }).capabilities).toEqual({ rdp: false });
  });

  it('preserves addresses and ports the operator actually chose', () => {
    const host = HostSchema.parse({
      ...MIN_IN,
      ssh: { ...MIN_IN.ssh, port: 2202 },
      alternateAddresses: ['10.0.0.9', 'um780.lan'],
      rdp: { user: 'operator', port: 3390, width: 1280, height: 720 },
    });
    expect(host.ssh.port).toBe(2202);
    expect(host.alternateAddresses).toEqual(['10.0.0.9', 'um780.lan']);
    expect(host.rdp).toEqual({ port: 3390, user: 'operator', width: 1280, height: 720 });
  });

  const HOST_REJECTS: Array<{ label: string; payload: unknown; path: string }> = [
    { label: 'name is empty', payload: { ...MIN_IN, name: '' }, path: 'name' },
    { label: 'address is absent', payload: { ...MIN_IN, address: undefined }, path: 'address' },
    { label: 'os is macos', payload: { ...MIN_IN, os: 'macos' }, path: 'os' },
    { label: 'os is Linux rather than linux', payload: { ...MIN_IN, os: 'Linux' }, path: 'os' },
    { label: 'ssh block is absent', payload: { ...MIN_IN, ssh: undefined }, path: 'ssh' },
    { label: 'ssh user is empty', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, user: '' } }, path: 'ssh.user' },
    { label: 'ssh privateKeyPath is empty', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, privateKeyPath: '' } }, path: 'ssh.privateKeyPath' },
    { label: 'ssh password is empty', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, password: '' } }, path: 'ssh.password' },
    { label: 'ssh passwordEnv is empty', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, passwordEnv: '' } }, path: 'ssh.passwordEnv' },
    { label: 'ssh passwordEnv is lower case', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, passwordEnv: 'um780_pw' } }, path: 'ssh.passwordEnv' },
    { label: 'ssh passwordEnv has a dash', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, passwordEnv: 'UM780-PW' } }, path: 'ssh.passwordEnv' },
    { label: 'ssh has no credential at all', payload: { ...MIN_IN, ssh: { user: 'builder' } }, path: 'ssh.privateKeyPath' },
    { label: 'ssh port is 0', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, port: 0 } }, path: 'ssh.port' },
    { label: 'ssh port is 65536', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, port: 65536 } }, path: 'ssh.port' },
    { label: 'ssh port is 22.5', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, port: 22.5 } }, path: 'ssh.port' },
    { label: 'ssh port is the string 22', payload: { ...MIN_IN, ssh: { ...MIN_IN.ssh, port: '22' } }, path: 'ssh.port' },
    { label: 'rdp block is present without a user', payload: { ...MIN_IN, rdp: {} }, path: 'rdp.user' },
    { label: 'rdp port is 0', payload: { ...MIN_IN, rdp: { user: 'operator', port: 0 } }, path: 'rdp.port' },
    { label: 'rdp port is 65536', payload: { ...MIN_IN, rdp: { user: 'operator', port: 65536 } }, path: 'rdp.port' },
    { label: 'rdp width is 639', payload: { ...MIN_IN, rdp: { user: 'operator', width: 639 } }, path: 'rdp.width' },
    { label: 'rdp width is 7681', payload: { ...MIN_IN, rdp: { user: 'operator', width: 7681 } }, path: 'rdp.width' },
    { label: 'rdp height is 479', payload: { ...MIN_IN, rdp: { user: 'operator', height: 479 } }, path: 'rdp.height' },
    { label: 'rdp height is 4321', payload: { ...MIN_IN, rdp: { user: 'operator', height: 4321 } }, path: 'rdp.height' },
    { label: 'capabilities.rdp is the string yes', payload: { ...MIN_IN, capabilities: { rdp: 'yes' } }, path: 'capabilities.rdp' },
    { label: 'alternateAddresses is a bare string', payload: { ...MIN_IN, alternateAddresses: '10.0.0.9' }, path: 'alternateAddresses' },
    { label: 'alternateAddresses carries a number', payload: { ...MIN_IN, alternateAddresses: ['10.0.0.9', 9] }, path: 'alternateAddresses.1' },
  ];

  it.each(HOST_REJECTS)('rejects $label and names $path', (row) => {
    expect(rejectedPath(() => HostSchema.parse(row.payload))).toBe(row.path);
  });

  // An ssh block nobody can authenticate with is the one config mistake that no
  // field-level rule can see, so superRefine says what to add.
  it('refuses an ssh block with no credential and names the three that would do', () => {
    expect(() => HostSchema.parse({ ...MIN_IN, ssh: { user: 'builder' } })).toThrow(/needs at least one of/);
    expect(() => HostSchema.parse({ ...MIN_IN, ssh: { user: 'builder' } })).toThrow(/privateKeyPath/);
  });

  describe('refuses keys it does not know', () => {
    it('refuses an unknown host-level key and blames the host object', () => {
      const payload = { ...MIN_IN, nickname: 'lathe bench' };
      expect(rejectedPath(() => HostSchema.parse(payload))).toBe('');
      // zod reports the offending key name, not a field path, so the operator
      // can still find the line they mistyped.
      expect(() => HostSchema.parse(payload)).toThrow(/nickname/);
    });

    it('refuses an unknown key inside ssh rather than ignoring it', () => {
      const payload = { ...MIN_IN, ssh: { ...MIN_IN.ssh, hostFingerprint: 'SHA256:abc' } };
      expect(rejectedPath(() => HostSchema.parse(payload))).toBe('ssh');
      expect(() => HostSchema.parse(payload)).toThrow(/hostFingerprint/);
    });

    it('refuses an unknown key inside rdp', () => {
      const payload = { ...MIN_IN, rdp: { user: 'operator', delegation: 'full' } };
      expect(rejectedPath(() => HostSchema.parse(payload))).toBe('rdp');
      expect(() => HostSchema.parse(payload)).toThrow(/delegation/);
    });
  });
});

describe('ConfigSchema', () => {
  it('accepts a one-host config and prefaults safety', () => {
    // safety is not marked optional; SafetySchema's .prefault({}) is what lets
    // a config file that never mentions [safety] still get both defaults.
    expect(ConfigSchema.parse({ hosts: [MIN_IN] })).toEqual(MIN_CFG);
    expect(ConfigSchema.parse({ hosts: [MIN_IN], safety: {} })).toEqual(MIN_CFG);
  });

  it('keeps safety values the operator chose', () => {
    const cfg = ConfigSchema.parse({ hosts: [MIN_IN], safety: { refuseSelfSevering: false } });
    expect(cfg.safety).toEqual({ refuseSelfSevering: false });
  });

  it('accepts a two-host config with an explicit defaultHost', () => {
    const cfg = ConfigSchema.parse({
      hosts: [MIN_IN, { ...MIN_IN, name: 'press-room', address: '192.168.4.20', os: 'windows' }],
      defaultHost: 'press-room',
    });
    expect(cfg.hosts.length).toBe(2);
    expect(cfg.hosts[1]).toEqual({
      name: 'press-room',
      address: '192.168.4.20',
      os: 'windows',
      ssh: { user: 'builder', privateKeyPath: '/home/builder/.ssh/id_ed25519' },
      alternateAddresses: [],
      capabilities: { rdp: false },
    });
    expect(cfg.defaultHost).toBe('press-room');
    expect(cfg.safety).toEqual({ refuseSelfSevering: true });
  });

  const CFG_REJECTS: Array<{ label: string; payload: unknown; path: string }> = [
    { label: 'hosts is an empty array', payload: { hosts: [] }, path: 'hosts' },
    { label: 'hosts is missing', payload: { defaultHost: 'um780' }, path: 'hosts' },
    { label: 'hosts is a single object instead of a list', payload: { hosts: MIN_IN }, path: 'hosts' },
    { label: 'the second host has os macos', payload: { hosts: [MIN_IN, { ...MIN_IN, os: 'macos' }] }, path: 'hosts.1.os' },
    { label: 'the first host has capabilities.rdp = 1', payload: { hosts: [{ ...MIN_IN, capabilities: { rdp: 1 } }] }, path: 'hosts.0.capabilities.rdp' },
    { label: 'the first host has an empty name', payload: { hosts: [{ ...MIN_IN, name: '' }] }, path: 'hosts.0.name' },
    { label: 'refuseSelfSevering is the string true', payload: { hosts: [MIN_IN], safety: { refuseSelfSevering: 'true' } }, path: 'safety.refuseSelfSevering' },
    { label: 'an unknown key sits inside safety', payload: { hosts: [MIN_IN], safety: { selfSevering: true } }, path: 'safety' },
    { label: 'the first host has an ssh block with no credential', payload: { hosts: [{ ...MIN_IN, ssh: { user: 'builder' } }] }, path: 'hosts.0.ssh.privateKeyPath' },
    { label: 'the first host has a lower-case ssh passwordEnv', payload: { hosts: [{ ...MIN_IN, ssh: { ...MIN_IN.ssh, passwordEnv: 'um780_pw' } }] }, path: 'hosts.0.ssh.passwordEnv' },
    { label: 'an unknown key sits beside hosts', payload: { hosts: [MIN_IN], notes: 'lathe' }, path: '' },
    { label: 'an unknown key sits inside a host', payload: { hosts: [{ ...MIN_IN, nickname: 'lathe' }] }, path: 'hosts.0' },
  ];

  it.each(CFG_REJECTS)('rejects $label and blames $path', (row) => {
    expect(rejectedPath(() => ConfigSchema.parse(row.payload))).toBe(row.path);
  });

  it('refuses a key it does not know inside safety by name', () => {
    expect(() => ConfigSchema.parse({ hosts: [MIN_IN], safety: { selfSevering: true } })).toThrow(/selfSevering/);
  });

  // The schema's job is shape; the name it points at is a resolution concern, so
  // a defaultHost that matches nothing parses here and is refused one layer up.
  it('accepts a defaultHost that names no host, and the loader is what refuses it', () => {
    const cfg = ConfigSchema.parse({ hosts: [MIN_IN], defaultHost: 'ghost' });
    expect(cfg.defaultHost).toBe('ghost');
    // resolveDefaultHost echoes what it was given; it only refuses when nothing
    // was chosen at all.
    expect(resolveDefaultHost(cfg)).toBe('ghost');
    expect(() => parseConfigText(GHOST_DEFAULT_TOML, 'inline/ghost-default.toml')).toThrow(/does not match any host/);
  });
});
});

describe('config loader (from loader.test.ts)', () => {
function fixture(name: string): [string, string] {
  const url = new URL(`../fixtures/${name}`, import.meta.url);
  const path = fileURLToPath(url);
  return [readFileSync(path, 'utf8'), path];
}

function expectConfigError(fn: () => unknown): ConfigError {
  let failure: unknown;
  try {
    fn();
  } catch (caught) {
    failure = caught;
  }
  if (failure instanceof ConfigError) {
    return failure;
  }
  throw new Error(`expected a ConfigError, got: ${String(failure)}`);
}

const MIN_TOML = `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
`;

const MIN_PARSED: ControlConfig = {
  hosts: [
    {
      name: 'um780',
      address: '10.0.0.7',
      os: 'linux',
      ssh: { user: 'builder', privateKeyPath: '/home/builder/.ssh/id_ed25519' },
      alternateAddresses: [],
      capabilities: { rdp: false },
    },
  ],
  safety: { refuseSelfSevering: true },
};

const GOOD_PARSED: ControlConfig = {
  defaultHost: 'shop-floor',
  hosts: [
    {
      name: 'shop-floor',
      address: '10.0.0.7',
      os: 'linux',
      ssh: { user: 'builder', privateKeyPath: '/home/builder/.ssh/id_ed25519' },
      alternateAddresses: ['10.0.0.9', '10.0.0.10'],
      capabilities: { rdp: false },
    },
    {
      name: 'press-room',
      address: '192.168.4.20',
      os: 'windows',
      ssh: { user: 'operator', privateKeyPath: 'C:/Users/operator/.ssh/id_ed25519' },
      rdp: {
        user: 'operator',
        domain: 'CONTOSO',
        credentialTarget: 'TERMSRV/press-room',
        passwordEnv: 'CONTROL_MCP_PW_PRESS_ROOM',
        width: 1280,
        height: 720,
      },
      alternateAddresses: [],
      capabilities: { rdp: true },
    },
  ],
  safety: { refuseSelfSevering: true },
};

const TWO_HOSTS_NO_DEFAULT = `[[hosts]]
name = "shop-floor"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"

[[hosts]]
name = "press-room"
address = "192.168.4.20"
os = "windows"

[hosts.ssh]
user = "operator"
privateKeyPath = "C:/Users/operator/.ssh/id_ed25519"
`;

// Only used for keys that do not collide with the host keys above it, because
// TOML refuses a key twice in the same table.
const AT_HOST_LEVEL = (extra: string): string => `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"
${extra}

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
`;

const AT_ROOT_LEVEL = (extra: string): string => `${extra}

${MIN_TOML}
`;

const MIN_NO_CREDENTIAL_TOML = `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
`;

describe('parseConfigText', () => {
  it('parses the fixture and applies every transport default', () => {
    const [text, path] = fixture('hosts.good.toml');
    expect(parseConfigText(text, path)).toEqual(GOOD_PARSED);
  });

  it('parses the smallest legal config, which has no [safety] section', () => {
    expect(parseConfigText(MIN_TOML, 'inline/min.toml')).toEqual(MIN_PARSED);
  });

  it('keeps an rdp block that carries domain, credentialTarget, and passwordEnv', () => {
    const cfg = parseConfigText(
      AT_HOST_LEVEL(`
[hosts.rdp]
user = "operator"
domain = "CONTOSO"
credentialTarget = "TERMSRV/um780"
passwordEnv = "CONTROL_MCP_PW_UM780"`),
      'inline/rdp-indirection.toml',
    );
    const rdp = cfg.hosts[0].rdp;
    expect(rdp).toBeDefined();
    expect(rdp?.domain).toBe('CONTOSO');
    expect(rdp?.credentialTarget).toBe('TERMSRV/um780');
    expect(rdp?.passwordEnv).toBe('CONTROL_MCP_PW_UM780');
    expect(rdp?.port).toBeUndefined();
    expect(rdp?.width).toBe(1920);
  });

  // Any one of the three credentials is enough, so a config that keeps the
  // secret out of the file (and out of the process arguments) is accepted.
  it('accepts an ssh credential that comes only from an environment variable', () => {
    const cfg = parseConfigText(
      `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
passwordEnv = "CONTROL_MCP_PW_UM780"
`,
      'inline/env-credential.toml',
    );
    expect(cfg.hosts[0].ssh.passwordEnv).toBe('CONTROL_MCP_PW_UM780');
    expect(cfg.hosts[0].ssh.privateKeyPath).toBeUndefined();
    expect(cfg.hosts[0].ssh.port).toBeUndefined();
  });

  describe('refuses wrong shapes and names the offending key', () => {
    const WRONG_SHAPES: Array<{ label: string; toml: string; path: string }> = [
      {
        label: 'os is a number',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = 7

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
`,
        path: 'hosts.0.os',
      },
      {
        label: 'name is empty',
        toml: `[[hosts]]
name = ""
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
`,
        path: 'hosts.0.name',
      },
      {
        label: 'a host has no ssh table',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"
`,
        path: 'hosts.0.ssh',
      },
      {
        label: 'ssh user is empty',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = ""
privateKeyPath = "/home/builder/.ssh/id_ed25519"
`,
        path: 'hosts.0.ssh.user',
      },
      {
        label: 'ssh port is above the range',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
port = 70000
`,
        path: 'hosts.0.ssh.port',
      },
      {
        label: 'ssh password is empty',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
password = ""
`,
        path: 'hosts.0.ssh.password',
      },
      {
        label: 'ssh passwordEnv is lower case',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
privateKeyPath = "/home/builder/.ssh/id_ed25519"
passwordEnv = "um780_pw"
`,
        path: 'hosts.0.ssh.passwordEnv',
      },
      {
        label: 'ssh has no credential at all',
        toml: `[[hosts]]
name = "um780"
address = "10.0.0.7"
os = "linux"

[hosts.ssh]
user = "builder"
`,
        path: 'hosts.0.ssh.privateKeyPath',
      },
      { label: 'alternateAddresses is a bare string', toml: AT_HOST_LEVEL('alternateAddresses = "10.0.0.9"'), path: 'hosts.0.alternateAddresses' },
      { label: 'capabilities is a bare boolean', toml: AT_HOST_LEVEL('capabilities = true'), path: 'hosts.0.capabilities' },
      { label: 'capabilities.rdp is a string', toml: AT_HOST_LEVEL('[hosts.capabilities]\nrdp = "yes"'), path: 'hosts.0.capabilities.rdp' },
      { label: 'an rdp width is a string', toml: AT_HOST_LEVEL('\n[hosts.rdp]\nuser = "operator"\nwidth = "1920"'), path: 'hosts.0.rdp.width' },
      { label: 'hosts is an empty array', toml: 'hosts = []', path: 'hosts' },
    ];

    it.each(WRONG_SHAPES)('refuses $label and blames $path', (row) => {
      const error = expectConfigError(() => parseConfigText(row.toml, 'inline/table-driven.toml'));
      expect(error.path).toBe(row.path);
    });

    it('refuses an ssh block nobody can authenticate with and says what to add', () => {
      const error = expectConfigError(() => parseConfigText(MIN_NO_CREDENTIAL_TOML, 'inline/no-credential.toml'));
      expect(error.path).toBe('hosts.0.ssh.privateKeyPath');
      expect(error.message).toContain('needs at least one of');
    });

    it('refuses a config with no hosts at all', () => {
      const error = expectConfigError(() => parseConfigText('defaultHost = "um780"\n', 'inline/no-hosts.toml'));
      expect(error.path).toBe('hosts');
    });

    it('refuses an unknown root key and admits there is no field path to name', () => {
      const error = expectConfigError(() => parseConfigText(AT_ROOT_LEVEL('notes = "lathe"'), 'inline/extra-root-key.toml'));
      expect(error.path).toBeUndefined();
      expect(error.hint).toBe('Offending key: <root>');
      expect(error.message).toContain('notes');
    });

    it('refuses an unknown key inside a host and blames the host itself', () => {
      const error = expectConfigError(() => parseConfigText(AT_HOST_LEVEL('nickname = "lathe"'), 'inline/extra-host-key.toml'));
      expect(error.path).toBe('hosts.0');
      expect(error.message).toContain('nickname');
    });

    it('points at a wrong-typed port in the checked-in fixture', () => {
      const [text, path] = fixture('hosts.bad-type.toml');
      const error = expectConfigError(() => parseConfigText(text, path));
      expect(error.name).toBe('ConfigError');
      expect(error.path).toBe('hosts.0.ssh.port');
      expect(error.hint).toBe('Offending key: hosts.0.ssh.port');
    });

    it('refuses a defaultHost that names no host', () => {
      const error = expectConfigError(() => parseConfigText(AT_ROOT_LEVEL('defaultHost = "ghost"'), 'inline/ghost-default.toml'));
      expect(error.path).toBe('defaultHost');
      expect(error.message).toContain('does not match any host');
    });

    it('refuses broken TOML before it ever reaches the schema', () => {
      const error = expectConfigError(() => parseConfigText('[[hosts]\nname = "um780"\n', 'inline/broken.toml'));
      expect(error.message).toContain('TOML syntax error');
      expect(error.hint).toBe('Check for a missing quote or bracket.');
      expect(error.path).toBeUndefined();
    });
  });
});

describe('resolveDefaultHost', () => {
  it('returns the explicit defaultHost', () => {
    const [text, path] = fixture('hosts.good.toml');
    expect(resolveDefaultHost(parseConfigText(text, path))).toBe('shop-floor');
  });

  it('falls back to the only host when none was chosen', () => {
    expect(resolveDefaultHost(parseConfigText(MIN_TOML, 'inline/min.toml'))).toBe('um780');
  });

  it('refuses to guess between two hosts and names both ways out', () => {
    const cfg = parseConfigText(TWO_HOSTS_NO_DEFAULT, 'inline/two-hosts.toml');
    expect(() => resolveDefaultHost(cfg)).toThrow(/ambiguous/);
    const error = expectConfigError(() => resolveDefaultHost(cfg));
    expect(error.path).toBe('defaultHost');
    expect(error.message).toContain('shop-floor, press-room');
    expect(error.hint).toContain('Set defaultHost');
  });
});

describe('getHost', () => {
  it('resolves the host named by defaultHost', () => {
    const [text, path] = fixture('hosts.good.toml');
    const cfg = parseConfigText(text, path);
    expect(getHost(cfg)).toEqual(GOOD_PARSED.hosts[0]);
    expect(getHost(cfg, 'press-room')).toEqual(GOOD_PARSED.hosts[1]);
  });

  it('resolves a host by address as well as by name', () => {
    const [text, path] = fixture('hosts.good.toml');
    const host = getHost(parseConfigText(text, path), '192.168.4.20');
    expect(host.name).toBe('press-room');
    expect(host.rdp?.credentialTarget).toBe('TERMSRV/press-room');
  });

  it('refuses an unknown name and lists the candidates it does have', () => {
    const [text, path] = fixture('hosts.good.toml');
    const cfg = parseConfigText(text, path);
    expect(() => getHost(cfg, 'ghost')).toThrow(/Unknown host "ghost"/);
    const error = expectConfigError(() => getHost(cfg, 'ghost'));
    expect(error.path).toBe('hosts');
    // The hint now names addresses too, so a caller that passed an address can
    // learn which host owns it rather than only the host names.
    expect(error.hint).toContain('Known hosts');
    expect(error.hint).toContain('shop-floor');
    expect(error.hint).toContain('press-room');
    expect(error.hint).toContain('192.168.4.20');
  });

  it('inherits the ambiguity refusal when no host was named', () => {
    const cfg = parseConfigText(TWO_HOSTS_NO_DEFAULT, 'inline/two-hosts.toml');
    const error = expectConfigError(() => getHost(cfg));
    expect(error.message).toContain('ambiguous');
    expect(error.path).toBe('defaultHost');
  });
});
});

describe('config secrets (from config-secrets.test.ts)', () => {
// Every case here mutates process.env or the filesystem, so nothing may leak:
// withEnv restores each touched name to exactly what it was (including absent),
// and the temp directory is created per test and removed after it.
function withEnv(vars: Record<string, string | undefined>, fn: () => void): void {
  const saved = new Map<string, string | undefined>();
  for (const name of Object.keys(vars)) saved.set(name, process.env[name]);
  try {
    for (const [name, value] of Object.entries(vars)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
    fn();
  } finally {
    for (const [name, value] of saved) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  }
}

function expectControlError(fn: () => unknown): ControlError {
  let failure: unknown;
  try {
    fn();
  } catch (caught) {
    failure = caught;
  }
  if (failure instanceof ControlError) {
    return failure;
  }
  throw new Error(`expected a ControlError, got: ${String(failure)}`);
}

describe('expandPath', () => {
  it('expands a bare ~ to the home directory', () => {
    expect(expandPath('~')).toBe(homedir());
  });

  it('expands ~/keys/id under the home directory', () => {
    expect(expandPath('~/keys/id')).toBe(join(homedir(), 'keys', 'id'));
  });

  it('expands the Windows-shaped ~\\keys\\id under the home directory', () => {
    const expanded = expandPath('~\\keys\\id');
    expect(expanded.startsWith(join(homedir(), 'keys'))).toBe(true);
    // A POSIX path may legitimately contain a backslash, so the exact spelling
    // is only pinned where a backslash is a separator.
    if (process.platform === 'win32') expect(expanded).toBe(join(homedir(), 'keys', 'id'));
  });

  it('expands %USERPROFILE%\\keys\\id under the profile directory', () => {
    const home = homedir();
    withEnv({ USERPROFILE: home }, () => {
      const expanded = expandPath('%USERPROFILE%\\keys\\id');
      expect(expanded).not.toContain('%USERPROFILE%');
      expect(expanded.startsWith(resolve(home))).toBe(true);
      if (process.platform === 'win32') expect(expanded).toBe(join(home, 'keys', 'id'));
    });
  });

  it('expands an environment token in any position of a configured path', () => {
    const root = join(tmpdir(), 'control-mcp-secrets-root');
    withEnv({ CONTROL_MCP_TEST_ROOT: root }, () => {
      expect(expandPath(`%CONTROL_MCP_TEST_ROOT%${sep}id_ed25519`)).toBe(join(root, 'id_ed25519'));
      expect(expandPath(`%CONTROL_MCP_TEST_ROOT%`)).toBe(root);
    });
  });

  it('leaves an unset %VAR% token in place instead of collapsing the path', () => {
    withEnv({ CONTROL_MCP_NO_SUCH_ROOT: undefined }, () => {
      const expanded = expandPath('%CONTROL_MCP_NO_SUCH_ROOT%\\keys\\id');
      expect(expanded).toContain('%CONTROL_MCP_NO_SUCH_ROOT%');
      // Collapsing the unset name would have re-anchored 'keys' onto the cwd.
      expect(expanded).not.toBe(resolve(join('keys', 'id')));
    });
  });

  it('resolves a bare relative path against the server cwd, which is why configs should anchor paths', () => {
    expect(expandPath(join('keys', 'id_ed25519'))).toBe(join(process.cwd(), 'keys', 'id_ed25519'));
  });

  it('leaves an already absolute path alone', () => {
    const absolute = join(process.cwd(), 'keys', 'id_ed25519');
    expect(expandPath(absolute)).toBe(absolute);
  });
});

describe('readPasswordFromEnv', () => {
  it('returns the value with an env: source that never repeats the password', () => {
    withEnv({ CONTROL_MCP_PW_LANBOX: 's3cret' }, () => {
      const secret = readPasswordFromEnv('lanbox');
      if (!secret) throw new Error('expected a resolved secret');
      expect(secret.value).toBe('s3cret');
      expect(secret.source).toContain('CONTROL_MCP_PW_LANBOX');
      expect(secret.source).not.toContain('s3cret');
    });
  });

  it('honours an explicit envVar instead of the host-derived name', () => {
    withEnv({ CONTROL_MCP_PW_LANBOX: undefined, CONTROL_MCP_CUSTOM_PW: 's3cret' }, () => {
      const secret = readPasswordFromEnv('lanbox', 'CONTROL_MCP_CUSTOM_PW');
      if (!secret) throw new Error('expected a resolved secret');
      expect(secret.value).toBe('s3cret');
      expect(secret.source).toBe('env:CONTROL_MCP_CUSTOM_PW');
    });
  });

  it('returns undefined, not an empty string, for a genuinely unset variable', () => {
    withEnv({ CONTROL_MCP_PW_UNSET_HOST: undefined }, () => {
      expect(readPasswordFromEnv('unset-host')).toBeUndefined();
    });
  });

  it('refuses a variable that is set to an empty string instead of treating it as unset', () => {
    withEnv({ CONTROL_MCP_PW_EMPTY: '' }, () => {
      expect(() => readPasswordFromEnv('empty')).toThrow(/empty string/);
      const error = expectControlError(() => readPasswordFromEnv('empty'));
      expect(error.code).toBe('AUTH_FAILED');
      expect(error.message).toContain('CONTROL_MCP_PW_EMPTY');
      expect(error.message).toContain('is set to an empty string');
    });
  });

  it('reports an explicit empty envVar by the name the config used', () => {
    withEnv({ CONTROL_MCP_CUSTOM_PW: '' }, () => {
      const error = expectControlError(() => readPasswordFromEnv('lanbox', 'CONTROL_MCP_CUSTOM_PW'));
      expect(error.code).toBe('AUTH_FAILED');
      expect(error.message).toContain('CONTROL_MCP_CUSTOM_PW');
      expect(error.message).toContain('empty string');
    });
  });
});

describe('requirePrivateKey', () => {
  const MISSING = join(tmpdir(), 'control-mcp-secrets-missing', 'id_ed25519');

  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'control-mcp-secrets-'));
  });

  afterEach(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });

  it('refuses a key that does not exist with AUTH_FAILED saying not found', () => {
    expect(existsSync(MISSING)).toBe(false);
    const error = expectControlError(() => requirePrivateKey(MISSING, 'lanbox'));
    expect(error.code).toBe('AUTH_FAILED');
    expect(error.message).toContain('not found');
    expect(error.message).toContain('id_ed25519');
    if (!error.detail) throw new Error('expected the error to carry the path it rejected');
    expect(isAbsolute(String(error.detail.privateKeyPath))).toBe(true);
  });

  it('refuses a path whose parent exists but whose file does not, and names the expanded path', () => {
    const deep = join(dir, 'absent', 'id_ed25519');
    const error = expectControlError(() => requirePrivateKey(deep, 'lanbox'));
    expect(error.code).toBe('AUTH_FAILED');
    expect(error.message).toContain('not found');
    expect(error.message).toContain(deep);
  });

  it('refuses a directory with a message that says it is not a regular file', () => {
    const error = expectControlError(() => requirePrivateKey(dir, 'lanbox'));
    expect(error.code).toBe('AUTH_FAILED');
    expect(error.message).toContain('not a regular file');
  });

  it('returns the expanded absolute path for a readable key and never echoes its contents', () => {
    const keyPath = join(dir, 'id_ed25519');
    const secretKeyMaterial = '-----BEGIN OPENSSH PRIVATE KEY-----\nnever-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n';
    writeFileSync(keyPath, secretKeyMaterial);
    const resolvedPath = requirePrivateKey(keyPath, 'lanbox');
    expect(resolvedPath).toBe(keyPath);
    expect(isAbsolute(resolvedPath)).toBe(true);
    expect(resolvedPath).not.toContain('PRIVATE KEY');
  });

  // The unreadable-key branch (EACCES/EPERM) is covered by code inspection
  // rather than a test: forcing it needs an ACL change that a privileged CI
  // runner can silently satisfy, which would make the suite flaky in the
  // opposite direction.
});

describe('describeSecret', () => {
  const secret: ResolvedSecret = { value: 's3cret', source: 'env:CONTROL_MCP_PW_LANBOX' };

  it('names the source and nothing else', () => {
    expect(describeSecret(secret)).toBe('env:CONTROL_MCP_PW_LANBOX');
  });

  it('never leaks the value, directly or through JSON', () => {
    expect(describeSecret(secret)).not.toContain('s3cret');
    expect(JSON.stringify(describeSecret(secret))).not.toContain('s3cret');
    expect(JSON.stringify(secret)).toContain('s3cret');
  });

  it('describes a secret resolved from the environment without the password', () => {
    withEnv({ CONTROL_MCP_PW_LANBOX: 's3cret' }, () => {
      const resolved = readPasswordFromEnv('lanbox');
      if (!resolved) throw new Error('expected a resolved secret');
      expect(describeSecret(resolved)).toBe('env:CONTROL_MCP_PW_LANBOX');
      expect(describeSecret(resolved)).not.toContain('s3cret');
    });
  });
});
});
