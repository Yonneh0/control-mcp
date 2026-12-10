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
import { describe, expect, it } from 'vitest';
import { sentinelFor, wrapShellCommand } from '../src/transports/ssh.js';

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