// netprobe.test.ts — the network-probe module's one test file: classify/parse
// units, the RDP-policy allowlist guards, and the merged net_probe tool's
// shape lock. Merged from netprobe-hardening / netprobe-ssh / net-probe-shape;
// every case title preserved verbatim. The netprobe.js partial mock (ping /
// probeTcp stubs) comes from net-probe-shape and spreads the real module, so
// the pure-function cases keep the real implementations.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';
import {
  classifySshState,
  rdpPolicyCommand,
  parseRdpPolicyLine,
  hasTermsrvTarget,
  magicPacket,
  parseArpWindows,
  parseArpLinux,
  ipToLong,
  longToIp,
} from '../src/transports/netprobe.js';

// windowsRdpPolicy interpolated a config-supplied `address` (schema: only min(1),
// no character validation) into a PowerShell `net use` string and a `new RegExp`,
// and `probeUser` into `/user:<user>`, with no escaping. Config is operator-
// trusted, but unescaped interpolation is the class of bug that bites when a value
// is copy-pasted wrong or a config is generated elsewhere — so the command builder
// is now a pure function with an allowlist guard that fails safe toward refusal.

describe('rdpPolicyCommand — allowlist guards (fail-safe toward refusal)', () => {
  const decode = (b64: string) => Buffer.from(b64, 'base64').toString('utf16le');

  it('builds the probe command for an ordinary address and user', () => {
    const b64 = rdpPolicyCommand('10.255.0.5', 'User');
    const ps = decode(b64);
    // The UNC segment and the user slot carry the values verbatim.
    expect(ps).toContain('\\\\10.255.0.5\\IPC$ "" /user:User');
    expect(ps).toContain('System error (\\d+)');
    expect(ps).toContain('LimitBlankPasswordUse');
    expect(ps).toContain('UserAuthentication');
    expect(ps).toContain('net use \\\\10.255.0.5\\IPC$ /delete');
  });

  it('accepts common hostname, domain-qualified and underscore forms', () => {
    for (const [address, user] of [
      ['msi.internal.example', 'User'],
      ['WORKSTATION-1', 'user.name'],
      ['10.255.0.4', 'DOMAIN\\admin'],
      ['host_2', 'svc-acct'],
    ] as const) {
      expect(() => rdpPolicyCommand(address, user)).not.toThrow();
    }
  });

  it('refuses an address carrying a shell/regex metacharacter', () => {
    // `$`, backtick, `'`, `"`, space, backslash, `;`, `(`, `)`, `|`, `&` and
    // control bytes all either expand inside PowerShell double quotes or make
    // the downstream RegExp throw — none belong in an address.
    for (const bad of ['10.0.0.1; reboot', 'a b', 'a`id`', "a'b", 'a$(id)', 'a\\b', 'a|b', 'a&b', 'a(b', 'a)b', 'a\nb']) {
      expect(() => rdpPolicyCommand(bad, 'User')).toThrow(/address/);
    }
  });

  it('refuses a username that could break out of the /user: argument', () => {
    // The pre-fix builder produced `... /user:x'; Get-Process 2>&1` verbatim —
    // a single-quoted PowerShell splice. Now it is refused before interpolation.
    for (const bad of ["x'; Get-Process", 'a`id`', 'a$(id)', 'a b', 'a$b', 'a|b', 'a;b', 'a\nb']) {
      expect(() => rdpPolicyCommand('10.0.0.1', bad)).toThrow(/user/);
    }
  });
});

describe('parseRdpPolicyLine — extraction is honest about missing fields', () => {
  it('extracts lbp/nla/netuse/err and the blank-password verdict', () => {
    expect(parseRdpPolicyLine('lbp=1 nla=1 netuse=2 err=1327')).toEqual({
      limitBlankPasswordUse: 1,
      nlaRequired: true,
      netuseCode: '2',
      netuseErr: '1327',
      blankPasswordAccount: true,
    });
  });

  it('a wrong NON-blank password (1326) is NOT a blank-password account', () => {
    expect(parseRdpPolicyLine('lbp=1 nla=1 netuse=2 err=1326').blankPasswordAccount).toBe(false);
  });

  it('a blank network logon that succeeded (exit 0, no error code) is not blank-rejected', () => {
    expect(parseRdpPolicyLine('lbp=0 nla=1 netuse=0 err=').blankPasswordAccount).toBe(false);
  });

  it('leaves unknown fields absent rather than guessed', () => {
    expect(parseRdpPolicyLine('')).toEqual({});
    expect(parseRdpPolicyLine('no machine output here')).toEqual({});
    expect(parseRdpPolicyLine('lbp=1').limitBlankPasswordUse).toBe(1);
    expect(parseRdpPolicyLine('lbp=1').blankPasswordAccount).toBeUndefined();
  });
});

describe('hasTermsrvTarget — a literal address never breaks the match', () => {
  const out = 'Target: Domain:target=termsrv/10.255.0.11\nType: Domain Password';
  it('finds an exact termsrv target', () => {
    expect(hasTermsrvTarget(out, '10.255.0.11')).toBe(true);
    expect(hasTermsrvTarget(out, 'TERMSRV/10.255.0.11'.split('/')[1])).toBe(true);
  });
  it('returns false for a different host', () => {
    expect(hasTermsrvTarget(out, '10.255.0.99')).toBe(false);
  });
  it('an address with regex metacharacters is matched literally, not thrown on', () => {
    // Pre-fix this built `new RegExp('...termsrv/1.2[abc]\\b')` and threw.
    expect(() => hasTermsrvTarget('', '1.2[abc]')).not.toThrow();
    expect(hasTermsrvTarget('', '1.2[abc]')).toBe(false);
  });
});

describe('magicPacket', () => {
  const expectValid = (mac: string) => {
    const b = magicPacket(mac);
    expect(b).not.toBeNull();
    expect(b!.length).toBe(102);
    expect(b!.subarray(0, 6).equals(Buffer.alloc(6, 0xff))).toBe(true);
    const body = b!.subarray(6).toString('hex');
    expect(body).toBe('aabbccddeeff'.repeat(16));
  };
  it('accepts common MAC spellings and builds the 102-byte packet', () => {
    for (const mac of ['AA:BB:CC:DD:EE:FF', 'aa-bb-cc-dd-ee-ff', 'AABBCCDDEEFF', 'aa bb cc dd ee ff', 'aabb.ccdd.eeff', 'Aa-Bb.Cc:Dd eE fF']) {
      expectValid(mac);
    }
  });
  it('rejects malformed MACs', () => {
    for (const mac of ['', '   ', 'not-a-mac', 'AABBCCDDEEF', 'AABBCCDDEEFFG', '12:34:56']) {
      expect(magicPacket(mac)).toBeNull();
    }
  });
});

describe('parseArpWindows / parseArpLinux', () => {
  it('parses Windows ARP rows and skips the header/interface lines', () => {
    const rows = parseArpWindows(
      'Interface: 10.0.0.5 --- 0xb\n  Internet Address      Physical Address      Type\n  10.0.0.1              aa-bb-cc-dd-ee-ff    dynamic\n  10.0.0.2              11-22-33-44-55-66   static\n  224.0.0.22            01-00-5e-00-00-16   static\n',
    );
    // All three are genuine ARP rows (224.0.0.22 is a real multicast entry);
    // only the interface/header lines are dropped.
    expect(rows.map((r) => r.address).sort()).toEqual(['10.0.0.1', '10.0.0.2', '224.0.0.22']);
    expect(rows.find((r) => r.address === '10.0.0.1')!.mac).toBe('AA-BB-CC-DD-EE-FF');
    expect(rows.every((r) => r.source === 'arp')).toBe(true);
  });
  it('parses Linux ARP incl. incomplete entries with a null MAC', () => {
    // net-tools format (leading "? (IP) at").
    const rows = parseArpLinux(
      '? (10.0.0.1) at aa:bb:cc:dd:ee:ff [ether] on eth0\n? (10.0.0.9) at <incomplete> on eth0\n',
    );
    expect(rows.length).toBe(2);
    expect(rows.find((r) => r.address === '10.0.0.1')!.mac).toBe('AA:BB:CC:DD:EE:FF');
    expect(rows.find((r) => r.address === '10.0.0.9')!.mac).toBeNull();
    expect(rows[0].iface).toBe('eth0');
  });
});

describe('ipToLong / longToIp', () => {
  it('round-trips valid addresses and rejects invalid octets/formats', () => {
    expect(ipToLong('10.0.0.5')).toBe(167772165);
    expect(longToIp(167772165)).toBe('10.0.0.5');
    expect(ipToLong('256.0.0.1')).toBeNull();
    expect(ipToLong('10.0.0')).toBeNull();
    expect(ipToLong('abc')).toBeNull();
  });
});


// The bug this pins: a just-booted Windows box answers ICMP and opens RDP before
// sshd binds :22, so the TCP connect gets ECONNREFUSED. That is proof the host is
// ALIVE — it must classify as 'refused', not 'down'. Treating it as down is what
// made an operator (and this agent) conclude "msi is off" and reach for WoL.
describe('classifySshState', () => {
  it('a refused port on a pinging host is REFUSED, not down (host is up)', () => {
    expect(classifySshState(true, { ok: false, error: 'connect ECONNREFUSED 10.255.0.11:22' })).toBe('refused');
  });

  it('ready when the probe connects', () => {
    expect(classifySshState(true, { ok: true })).toBe('ready');
  });

  it('auth when the daemon answered but the credential was rejected', () => {
    expect(classifySshState(true, { ok: false, error: 'All configured authentication methods failed' })).toBe('auth');
    expect(classifySshState(true, { ok: false, error: 'no matching key' })).toBe('auth');
  });

  it('filtered when a pinging host times out or resets on the port', () => {
    expect(classifySshState(true, { ok: false, error: 'connect ETIMEDOUT' })).toBe('filtered');
    expect(classifySshState(true, { ok: false, error: 'Timed out while waiting for handshake' })).toBe('filtered');
    expect(classifySshState(true, { ok: false, error: 'connect ECONNRESET' })).toBe('filtered');
  });

  it('LISTENING when the port was proven open but the handshake reset (NOT "down")', () => {
    // The bug this pins: ssh.probe now proves TCP-open first. An ECONNRESET that
    // happens AFTER the socket connected means a daemon is answering (service is
    // UP). The old probe reported the identical message as 'filtered' = "service
    // down or firewalled" — a false negative for a healthy-but-settling service
    // (measured live on msi right after an sshd reinstall). tcpOpen true reclassifies.
    expect(classifySshState(true, { ok: false, tcpOpen: true, error: 'listening: handshake incomplete (read ECONNRESET)' })).toBe('listening');
    expect(classifySshState(true, { ok: false, tcpOpen: true, error: 'Handshake failed: no matching key exchange method' })).toBe('listening');
  });

  it('still auth (not ready, not listening) when tcp is open but the credential failed', () => {
    expect(classifySshState(true, { ok: false, tcpOpen: true, error: 'All configured authentication methods failed' })).toBe('auth');
  });

  it('down when nothing answered ping, regardless of the probe', () => {
    expect(classifySshState(false, { ok: false, error: 'connect ECONNREFUSED 10.255.0.11:22' })).toBe('down');
    expect(classifySshState(false, null)).toBe('down');
  });

  it('down when the host is up but no probe was run', () => {
    expect(classifySshState(true, null)).toBe('down');
  });

  it('unknown errors surface as error', () => {
    expect(classifySshState(true, { ok: false, error: 'socket hang up weirdly' })).toBe('error');
  });
});

// ===========================================================================
// Shape-lock for the local network-probe surface — the `probe` member of the
// merged `net` tool.
//
// History of this file:
//   * PRE-MERGE it pinned the old surface (net_ping / net_probe_tcp: schemas,
//     structured payloads, reply texts) and passed 5/5 on the old registry.
//   * It was then rewritten to the net_probe contract (net_ping + net_probe_tcp
//     merged, mode: 'ping' | 'tcp') and run ONCE against the OLD registry to
//     prove it fails there (fail-before), before that merge.
//   * UNIT 2 of the consolidation campaign merged net_probe into `net` beside
//     net_local's arp/cdp members. Every pin below was retargeted to the `net`
//     tool's probe member — same payloads, same texts, same refusals, new call
//     shape ({ args: { action: 'probe', ... } }). The registered-name
//     assertions now prove net_probe / net_local / net_ping / net_probe_tcp are
//     genuinely gone — no aliases, no shims.
//
// The transport functions ping/probeTcp are stubbed via vi.mock — no ICMP, no
// sockets, nothing touches the network. The fake MCP server captures each
// registerTool(name, {description, inputSchema}, cb) so schemas and handlers
// can be introspected and invoked directly.
// ===========================================================================

const netprobe = vi.hoisted(() => ({
  ping: vi.fn(),
  probeTcp: vi.fn(),
}));
vi.mock('../src/transports/netprobe.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/netprobe.js')>();
  return { ...orig, ping: netprobe.ping, probeTcp: netprobe.probeTcp };
});

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

describe('net merged-tool shape (probe member)', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

  beforeEach(() => {
    netprobe.ping.mockReset();
    netprobe.probeTcp.mockReset();
    dir = mkdtempSync(join(tmpdir(), 'ctl-netprobe-shape-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: any, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the shape test');
    }) as unknown as SshTransport;
    registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  // zod v4 unwrap: the registered schema is a ZodEffects (superRefine) around
  // z.object({ description?, args: discriminatedUnion }); resolve the probe
  // member's field shape by the action string it accepts.
  const probeFields = () => {
    const unwrap = (s: any): Record<string, any> =>
      typeof s?.safeParse === 'function' ? s._zod?.def?.shape : s;
    const shape = unwrap(tools.get('net')!.inputSchema);
    const args = shape.args as any;
    const options = (args.options ?? args._zod?.def?.options) as any[];
    const opt = options.find((o) => {
      try {
        unwrap(o).action.parse('probe');
        return true;
      } catch {
        return false;
      }
    });
    if (!opt) throw new Error("no member registered for action 'probe'");
    return unwrap(opt) as Record<string, any>;
  };

  it('registers net and NOT the pre-merge names (no aliases, no shims)', () => {
    expect(tools.has('net')).toBe(true);
    // Registered-name assertions: the old surface must be genuinely gone.
    expect(tools.has('net_probe')).toBe(false);
    expect(tools.has('net_local')).toBe(false);
    expect(tools.has('net_ping')).toBe(false);
    expect(tools.has('net_probe_tcp')).toBe(false);
    expect(tools.get('net')!.description).toContain('ping');
    expect(tools.get('net')!.description).toContain('tcp');
  });

  it('pins the probe member schema: mode/address/port/timeoutMs', () => {
    const shape = probeFields();
    expect(Object.keys(shape).sort()).toEqual(['action', 'address', 'mode', 'port', 'timeoutMs']);

    // mode defaults to 'ping'; only the two known dialects are accepted.
    expect(shape.mode.parse(undefined)).toBe('ping');
    expect(shape.mode.parse('ping')).toBe('ping');
    expect(shape.mode.parse('tcp')).toBe('tcp');
    expect(() => shape.mode.parse('udp')).toThrow();

    // address: required, non-empty (unchanged from both old tools).
    expect(shape.address.parse('192.0.2.7')).toBe('192.0.2.7');
    expect(() => shape.address.parse('')).toThrow();

    // port: optional in the schema (ping needs none); range rules unchanged
    // from net_probe_tcp. Requiring it for tcp is a handler-level BAD_ARGS.
    expect(shape.port.parse(undefined)).toBeUndefined();
    expect(shape.port.parse(22)).toBe(22);
    expect(() => shape.port.parse(0)).toThrow();
    expect(() => shape.port.parse(65536)).toThrow();
    expect(() => shape.port.parse(1.5)).toThrow();

    // timeoutMs: same bounds/default as both old tools.
    expect(shape.timeoutMs.parse(undefined)).toBe(2000);
    expect(() => shape.timeoutMs.parse(99)).toThrow();
    expect(() => shape.timeoutMs.parse(15001)).toThrow();
  });

  it('mode=ping returns the old net_ping payload and text verbatim', async () => {
    netprobe.ping.mockResolvedValue(true);
    const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'ping', address: '192.0.2.7', timeoutMs: 2000 } });
    expect(netprobe.ping).toHaveBeenCalledWith('192.0.2.7', 2000);
    expect(res.structuredContent).toEqual({ mode: 'ping', address: '192.0.2.7', reachable: true, timeoutMs: 2000 });
    expect(res.content[0].text).toBe('ping 192.0.2.7: reachable');
  });

  it('mode=ping no-reply keeps the old timeout text and payload', async () => {
    netprobe.ping.mockResolvedValue(false);
    const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'ping', address: '192.0.2.7', timeoutMs: 1500 } });
    expect(res.structuredContent).toEqual({ mode: 'ping', address: '192.0.2.7', reachable: false, timeoutMs: 1500 });
    expect(res.content[0].text).toBe('ping 192.0.2.7: no reply within 1500ms');
  });

  it('mode=tcp returns the old net_probe_tcp payload and text verbatim', async () => {
    netprobe.probeTcp.mockResolvedValue({ open: false, error: 'ECONNREFUSED' });
    const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'tcp', address: '192.0.2.7', port: 22, timeoutMs: 2000 } });
    expect(netprobe.probeTcp).toHaveBeenCalledWith('192.0.2.7', 22, 2000);
    expect(res.structuredContent).toEqual({ mode: 'tcp', address: '192.0.2.7', port: 22, open: false, error: 'ECONNREFUSED' });
    expect(res.content[0].text).toBe('tcp 192.0.2.7:22: closed (ECONNREFUSED)');
  });

  it('mode=tcp open case keeps the old open text (no error suffix)', async () => {
    netprobe.probeTcp.mockResolvedValue({ open: true });
    const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'tcp', address: '192.0.2.7', port: 3389, timeoutMs: 2000 } });
    expect(res.structuredContent).toEqual({ mode: 'tcp', address: '192.0.2.7', port: 3389, open: true, error: undefined });
    expect(res.content[0].text).toBe('tcp 192.0.2.7:3389: open');
  });

  it('mode=tcp without port refuses with BAD_ARGS named after the tcp action', async () => {
    const res = await tools.get('net')!.cb({ args: { action: 'probe', mode: 'tcp', address: '192.0.2.7', timeoutMs: 2000 } });
    expect(res.isError).toBe(true);
    expect(res.structuredContent.code).toBe('BAD_ARGS');
    // The refusal must name the action that failed (tcp) and the missing arg.
    expect(res.structuredContent.message).toContain('tcp');
    expect(res.structuredContent.message).toContain('port');
    // Nothing was probed.
    expect(netprobe.probeTcp).not.toHaveBeenCalled();
    expect(netprobe.ping).not.toHaveBeenCalled();
  });
});
