// ssh.test.ts — the SSH transport's one test file: shell framing and the
// sentinel protocol, session bookkeeping, probe classification, closeAll
// lifecycle, and the ps-sshd sentinel contract. Merged from ssh-shell /
// ssh-closeall / ssh-probe-classify / sentinel-contract; every case title and
// comment preserved verbatim.
import { describe, it, expect } from 'vitest';
import {
  SshTransport,
  errCodeFromSsh,
  sentinelFor,
  wrapShellCommand,
  parseShellResult,
  stripAnsi,
  probeResultFromError,
} from '../src/transports/ssh.js';
import { ControlError } from '../src/errors.js';
import type { ErrCode } from '../src/errors.js';
import type { HostConfig } from '../src/config/schema.js';

// The sentinel framing is now pure, exported helpers (sentinelFor /
// wrapShellCommand / parseShellResult), so the cross-talk safety that used to
// need a live host is unit-testable; the live half still skips without a host.
const U = 'sh-never-opened';

describe('errCodeFromSsh', () => {
  const CODES: ErrCode[] = ['AUTH_FAILED', 'HOST_UNREACHABLE', 'SESSION_GONE', 'REMOTE_ERROR', 'BAD_ARGS'];

  it.each(CODES)('passes through a ControlError $code unchanged', (code) => {
    expect(errCodeFromSsh(new ControlError(code, 'raised by the transport'))).toBe(code);
  });

  it('calls anything that is not a ControlError internal', () => {
    expect(errCodeFromSsh(new Error('socket hang up'))).toBe('INTERNAL');
    expect(errCodeFromSsh('a bare string')).toBe('INTERNAL');
    expect(errCodeFromSsh(undefined)).toBe('INTERNAL');
  });
});

describe('sentinel framing (per-command marker)', () => {
  it('gives every command in a session a UNIQUE marker (the recovery guarantee)', () => {
    // With a per-session marker (the old design) two commands shared one string,
    // so a late marker could not be told from the next command's — the reason a
    // timeout used to poison the session. A distinct seq is what prevents it.
    expect(sentinelFor('sh-1', 1)).not.toBe(sentinelFor('sh-1', 2));
    expect(sentinelFor('sh-1', 1)).toBe('CTL_MCP_sh-1_1_END');
    expect(sentinelFor('sh/we#ird', 9)).toBe('CTL_MCP_shweird_9_END'); // sanitised, shell/regex-safe
  });

  it('wraps the command so the shell prints the marker with its exit code', () => {
    const w = wrapShellCommand('ls -l', sentinelFor('sh-1', 3));
    expect(w.startsWith('{\nls -l\n')).toBe(true);
    expect(w).toContain('"$?"');
    expect(w).toContain('CTL_MCP_sh-1_3_END');
    expect(w.endsWith('2>/dev/null\n')).toBe(true);
  });

  // Issue #1: the marker line used to sit on the tty directly behind the
  // command, so anything reading stdin (nested ssh, read, bare wc) CONSUMED it —
  // the command then finished with the marker never printed and the reader saw a
  // false TIMEOUT over an idle prompt. The command group now runs with stdin off
  // the tty (`} < /dev/null`), so the marker line can never be eaten. Fails on
  // the old `command\n{ printf … }` framing: that line had no stdin redirect.
  it('runs the command with stdin redirected so it CANNOT eat the marker line (issue #1)', () => {
    const w = wrapShellCommand('ssh root@other id', sentinelFor('sh-1', 7));
    expect(w).toContain('} < /dev/null\n');
    // Braces (live shell, cwd/env persist), never a subshell.
    expect(w.startsWith('{\n')).toBe(true);
    // Closing brace alone on its line: a command ending in `&` still parses.
    expect(wrapShellCommand('sleep 1 &', 'M')).toContain('sleep 1 &\n} < /dev/null\n');
    // The marker line follows the redirected group, outside it.
    const markerAt = w.indexOf('{ printf');
    const redirAt = w.indexOf('} < /dev/null');
    expect(redirAt).toBeGreaterThan(-1);
    expect(markerAt).toBeGreaterThan(redirAt);
  });

  // What bash now emits for the issue's repro class: the group runs with stdin
  // at EOF, `read` gets EOF (honest exit 1), and the marker still prints — where
  // before, `read` had eaten the marker line and no amount of waiting resolved.
  it('parses a marker after a stdin-eating command that exited cleanly', () => {
    const marker = sentinelFor('sh-2', 9);
    const buffer =
      `{\r\nread x\r\n} < /dev/null\r\nroot@um780:~# { printf '\\n${marker}%s\\n' "$?" 2>/dev/null; } 2>/dev/null\r\n` +
      `\r\n${marker}1\r\nroot@um780:~# `;
    const res = parseShellResult(buffer, marker);
    expect(res?.exit).toBe('1'); // read's honest EOF exit, not a fabricated 0
  });

  it('resolves only on THIS command marker, not a stale one from a prior command', () => {
    const stale = sentinelFor('sh-1', 4); // an earlier command that finished late
    const active = sentinelFor('sh-1', 5);
    // The old per-session code matched the FIRST marker in the buffer — the stale
    // one — and would have wrongly returned exit 0 as the answer for command 5.
    const onlyStale = `a\r\n${stale}0\r\nb is still running`;
    expect(parseShellResult(onlyStale, active)).toBeNull();
    // Once the ACTIVE marker completes, its own exit code is reported.
    const done = `a\r\n${stale}0\r\nb\r\n${active}7\r\n`;
    const res = parseShellResult(done, active);
    expect(res?.exit).toBe('7');
  });

  it('does not resolve on the echoed wrapper fragment (%s, not digits)', () => {
    const active = sentinelFor('sh-1', 6);
    const echoFragment = `x\r\n{ printf '\\n${active}%s\\n' "$?" 2>/dev/null || echo ${active}?; } 2>/dev/null\r\n`;
    expect(parseShellResult(echoFragment, active)).toBeNull();
  });

  it('cuts the echoed wrapper line out of the reported output', () => {
    const marker = sentinelFor('sh-1', 5);
    const echo = `{ printf '\\n${marker}%s\\n' "$?" 2>/dev/null || echo ${marker}?; } 2>/dev/null`;
    const buffer = `hello\r\n${echo}\r\n${marker}0\r\n`;
    const res = parseShellResult(buffer, marker);
    expect(res?.exit).toBe('0');
    expect(res?.output).toBe('hello\r\n'); // wrapper echo excluded
  });

  // cmd.exe (the Windows OpenSSH default shell) is where the reported failure
  // lived: the POSIX printf sentinel is echoed back verbatim and never runs, so
  // a completed command's marker never appeared and the waiter hung. The
  // platform-aware wrapper uses `echo <marker>%errorlevel%`, which cmd DOES run.
  it('cmd.exe: observes the marker and strips the %errorlevel% wrapper line', () => {
    const marker = sentinelFor('sh-2', 1);
    const buffer =
      `C:\\Users\\y>echo hi\r\nhi\r\n` +
      `C:\\Users\\y>echo ${marker}%errorlevel%\r\n` + // echoed back: literal %errorlevel%, must NOT match
      `${marker}0\r\n`; // cmd ran it: marker + exit code -> this is what was never seen before
    const res = parseShellResult(buffer, marker, 'windows');
    expect(res?.exit).toBe('0');
    expect(res?.output).toContain('hi');
    expect(res?.output).not.toContain('%errorlevel%');
  });

  it('cmd.exe: reports a nonzero errorlevel honestly (not forced to 0)', () => {
    const marker = sentinelFor('sh-2', 2);
    const buffer = `C:\\>nope\r\n'nope' is not recognized\r\nC:\\>echo ${marker}%errorlevel%\r\n${marker}9009\r\n`;
    expect(parseShellResult(buffer, marker, 'windows')?.exit).toBe('9009');
  });

  it('cmd.exe: before the exit line completes, still returns null (no false match)', () => {
    const marker = sentinelFor('sh-2', 3);
    const buffer = `C:\\Users\\y>echo hi\r\nhi\r\nC:\\Users\\y>echo ${marker}%errorlevel%\r\n`;
    expect(parseShellResult(buffer, marker, 'windows')).toBeNull();
  });

  it('observes the marker even when a cursor-control code follows the digits (the real msi bytes)', () => {
    const marker = sentinelFor('sh-2', 4);
    // Real msi capture: the prompt emits ANSI cursor moves, so the exit digits
    // are followed by ESC[… , not `\r\n` — the old requirement never matched.
    const buffer = `yonneh@MSI C:\\>echo ${marker}%errorlevel%\r\n${marker}0\x1b[10;1Hyonneh@MSI C:\\>`;
    const res = parseShellResult(buffer, marker, 'windows');
    expect(res?.exit).toBe('0');
  });

  it('does not accept a number until a non-digit proves it complete (chunk-safe)', () => {
    const marker = sentinelFor('sh-2', 5);
    expect(parseShellResult(`x\n${marker}1`, marker)).toBeNull(); // buffer ends mid-number
    expect(parseShellResult(`x\n${marker}12\r\n`, marker)?.exit).toBe('12');
  });

  it('stripAnsi removes control codes but keeps text, CR and LF', () => {
    expect(stripAnsi('a\x1b[?25lb\x1b[7;1Hc\r\nd')).toBe('abc\r\nd');
  });
});

describe('session bookkeeping with no connection made', () => {
  const transport = new SshTransport();

  it('lists no sessions and knows no session object', () => {
    expect(transport.listSessions()).toEqual([]);
    expect(transport.getSession(U)).toBeUndefined();
  });

  it('refuses to run a command in a session it never opened', async () => {
    await expect(() => transport.runInShell(U, 'pwd')).rejects.toThrow(/No such shell session/);
  });

  it('says that closing a session it never opened did nothing', async () => {
    expect(await transport.closeShell(U)).toBe(false);
  });
});

// The live half of the protocol needs a real host, so the probe decides whether
// anything below is attempted; ok with an auth error means "the socket answered
// but we could not log in", which is not a usable shell.
// The target comes from the environment so no real address/credential is committed.
// With no CONTROL_MCP_TEST_HOST set, the probe targets loopback port 9 (discard —
// no service, instant RST on loopback): a REAL probe() call whose verdict is a
// real dead-connection failure, so the live cases still skip — but the fast tier
// never waits on a TCP timeout to an unreachable documentation address (that wait
// measured ~4 s and stalled the whole suite's tail).
const LIVE_ENV_SET = process.env.CONTROL_MCP_TEST_HOST !== undefined;
const LIVE = {
  name: process.env.CONTROL_MCP_TEST_HOST ?? 'never-probed',
  address: process.env.CONTROL_MCP_TEST_HOST ?? '127.0.0.1',
};
const liveHost: HostConfig = {
  name: LIVE.name,
  address: LIVE.address,
  os: 'linux',
  ssh: {
    port: process.env.CONTROL_MCP_TEST_PORT !== undefined ? Number(process.env.CONTROL_MCP_TEST_PORT) : (LIVE_ENV_SET ? 22 : 9),
    user: process.env.CONTROL_MCP_TEST_USER ?? 'root',
    privateKeyPath: process.env.CONTROL_MCP_TEST_KEY ?? '~/.ssh/id_ed25519',
  },
  alternateAddresses: [],
  capabilities: { rdp: false },
};

describe('the sentinel protocol against a live host', async () => {
  const transport = new SshTransport();
  const gate = await transport.probe(liveHost, liveHost.address);
  const live = gate.ok && !gate.error;

  it('never turns a dead connection into a thrown error, and says why', () => {
    expect(typeof gate.ok).toBe('boolean');
    expect(gate.ok || gate.error !== undefined).toBe(true);
  });

  it.skipIf(!live)('runs echo hello and reports the exit as zero', async () => {
    const result = await transport.exec(liveHost, liveHost.address, 'echo hello', { timeoutMs: 8000 });
    expect(result.stdout).toContain('hello');
    expect(result.code).toBe(0);
    // ssh2's close event hands the exit code only, so a clean exit leaves this
    // field absent rather than the declared null.
    expect(result.signal ?? null).toBeNull();
    expect(result.truncated).toBe(false);
    expect(result.durationMs >= 0).toBe(true);
    expect(result.stderr.includes('timeout')).toBe(false);
  });

  it.skipIf(!live)('keeps one shell across two commands and reports both exits', async () => {
    const session = await transport.openShell(liveHost, liveHost.address);
    const moved = await transport.runInShell(session.id, 'cd /tmp', 4000);
    const asked = await transport.runInShell(session.id, 'pwd', 4000);
    // The second call was accepted, which is the same-session proof: an
    // unanswered first command would have been refused with BAD_ARGS instead.
    expect(moved.closed).toBe(false);
    expect(asked.closed).toBe(false);
    expect(transport.getSession(session.id)).toBeDefined();
    // A shell that understood the POSIX wrapper answers with the exit label;
    // one that did not (cmd.exe) answers with the timeout notice instead.
    const labelled = /\[exit (0|\?)\]/.test(asked.output);
    if (labelled) {
      expect(moved.output).toContain('[exit 0]');
      expect(asked.output).toMatch(/^\s*\/tmp\s*$/m);
    } else {
      expect(asked.output).toContain('sentinel not seen');
    }
    await transport.closeShell(session.id);
    // A closed session is dropped from the map, so the next call is refused
    // immediately rather than after another safety-gate round trip.
    await expect(() => transport.runInShell(session.id, 'pwd')).rejects.toThrow(/No such shell session/);
  });
});

// closeAll lifecycle: closeAll is the dispose contract for the transport -
// after it, no live state may remain. liveClients tracks every opened Client
// by connect key; failing to clear it there kept references to dead clients
// alive after dispose.

describe('closeAll', () => {
  it('clears liveClients so a disposed transport keeps no dead-client references', () => {
    const ssh = new SshTransport();
    const internals = ssh as unknown as { liveClients: Map<string, unknown> };
    internals.liveClients.set('testbox|192.0.2.10|u', { tag: 'client' });
    ssh.closeAll();
    expect(internals.liveClients.size).toBe(0);
  });
});


// Pins two honesty rules of the SSH probe result mapping (ssh.ts probe()).
describe('probeResultFromError', () => {
  it('an authentication failure is NEVER ok:true (never reported as "ready")', () => {
    // Old bug: probe() returned { ok: true, error: 'auth' } on auth failure, and
    // classifySshState mapped ok:true straight to 'ready' — so a host listening
    // with the WRONG credential was reported as "ssh: READY — service listening
    // AND authenticating", a credential we never resolved. Must be ok:false.
    const r = probeResultFromError('All configured authentication methods failed', true);
    expect(r.ok).toBe(false);
    expect(r.error).toMatch(/authentication/i);
  });

  it('a handshake reset AFTER the port opened is a listening verdict (tcpOpen true)', () => {
    const r = probeResultFromError('read ECONNRESET', true);
    expect(r.ok).toBe(false);
    expect(r.tcpOpen).toBe(true);
    expect(r.error).toMatch(/handshake incomplete/i);
  });

  it('a TCP-level failure (port not open) keeps the raw error and tcpOpen false', () => {
    const r = probeResultFromError('connect ECONNREFUSED', false);
    expect(r.ok).toBe(false);
    expect(r.tcpOpen).toBe(false);
    expect(r.error).toContain('ECONNREFUSED');
  });
});

// ===========================================================================
// Contract test for the in-band completion sentinel shared with the in-tree
// ps-sshd Windows SSH server (cycle-4 D-3).
//
// The two projects agree on ONE wire format:
//   * control-mcp emits `CTL_MCP_<id>_<seq>_END` (sentinelFor,
//     src/transports/ssh.ts) and wraps windows-shell commands as
//     `echo <marker>%errorlevel%` (wrapShellCommand).
//   * ps-sshd's bridge rewrites exactly that shape: translate_shell_line
//     (src/ps-sshd/src/bridge.cpp) matches the `%errorlevel%` suffix
//     (bridge.cpp:33) and the `_END` marker inside the echoed token
//     (bridge.cpp:38), rewriting to
//     `Write-Output ('<marker>' + [int]$LASTEXITCODE)`.
//
// The ps-sshd end of this contract is pinned by test_translate_shell_line
// (src/ps-sshd/tests/test_main.cpp:178-191), which feeds the literal
// control-mcp sentinel `echo CTL_MCP_42_END%errorlevel%` through the
// translator and asserts the PowerShell rewrite. That suite cannot run here
// (ps-sshd is built by its own toolchain, off-limits to this repo's gates),
// so this file pins the control-mcp end, naming the same constants on both
// sides: any format drift on either side now fails a named test instead of
// silently hanging live shell sessions waiting for a marker that never comes.
// ===========================================================================

describe('sentinel _END contract with ps-sshd translate_shell_line', () => {
  it('sentinelFor produces CTL_MCP_<id>_<seq>_END — the marker bridge.cpp keys on', () => {
    expect(sentinelFor('abc-123', 42)).toBe('CTL_MCP_abc-123_42_END');
    // bridge.cpp:38 matches on the `_END` marker; losing the suffix breaks
    // translation and the session would hang until the read timeout.
    expect(sentinelFor('x', 1).endsWith('_END')).toBe(true);
  });

  it('sentinelFor sanitises to shell-safe characters (bridge matches \\S+ tokens)', () => {
    // translate_shell_line's cmd-style recognition is `echo (\S+)%errorlevel%`;
    // whitespace or quoting inside the marker would defeat the match.
    expect(sentinelFor('a b/c!d', 7)).toBe('CTL_MCP_abcd_7_END');
  });

  it('windows wrap is `echo <marker>%errorlevel%` — the exact shape bridge.cpp rewrites', () => {
    const marker = sentinelFor('s', 9);
    const line = wrapShellCommand('dir', marker, 'windows');
    expect(line).toBe(`dir\r\necho ${marker}%errorlevel%\r\n`);
    // The two constants bridge.cpp checks, both present in the wrapped line:
    expect(line).toContain('%errorlevel%'); // suffix check, bridge.cpp:33
    expect(line).toContain('_END'); // marker check, bridge.cpp:38
  });

  it('posix wrap carries the marker for the in-band reader (same _END contract)', () => {
    const marker = sentinelFor('s', 3);
    const wrapped = wrapShellCommand('echo hi', marker, 'posix');
    expect(wrapped).toContain(marker);
    expect(wrapped).toContain(`${marker}%s`); // printf '\n<marker>%s\n' "$?"
    expect(marker.endsWith('_END')).toBe(true);
  });
});
