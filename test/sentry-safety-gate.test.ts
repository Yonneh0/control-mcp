import { describe, it, expect } from 'vitest';
import { checkCommand } from '../src/safety.js';
import type { GuardOptions } from '../src/safety.js';

// Sentry audit (cycle-5, lane: caller-controlled strings reaching shells).
// Characterization of the safety gate's CURRENT behaviour, read from
// src/safety.ts at d1e5866. Two kinds of test live here:
//
//  - PASSING ratchet tests: the refused set stays refused (no regression of
//    the self-sever screen) and the allowed set stays allowed (the anchor and
//    over-refusal guards hold). These pin behaviour I read and verified.
//  - it.skip DEFECT tests (ids sentry-F1..F3): real under-refusals I measured
//    by reading the pattern set. Each asserts the DESIRED refusal, which
//    currently FAILS; they are skipped per protocol and reported in the audit
//    findings. Do not un-skip without fixing the gate.
//
// Everything here is pure: checkCommand is a string function, no transport, no
// process, no network.

const WIN_SSH: GuardOptions = { refuseSelfSevering: true, transport: 'ssh', platform: 'windows' };
const WIN_RDP: GuardOptions = { refuseSelfSevering: true, transport: 'rdp', platform: 'windows' };
const LINUX_SSH: GuardOptions = { refuseSelfSevering: true, transport: 'ssh', platform: 'linux' };
const UNKNOWN_SSH: GuardOptions = { refuseSelfSevering: true, transport: 'ssh', platform: 'unknown' };

function b64(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

describe('safety gate: the refused set stays refused', () => {
  const refused: Array<[string, GuardOptions]> = [
    // direct controllers, canonical spelling
    ['net stop sshd', WIN_SSH],
    ['NET STOP SSHD', WIN_SSH],
    ['net.exe stop sshd', WIN_SSH],
    ['Stop-Service -Name sshd', WIN_SSH],
    ['Restart-Service sshd', WIN_SSH],
    ['Start-Service sshd', WIN_SSH],
    ['sc stop sshd', WIN_SSH],
    ['sc.exe stop sshd', WIN_SSH],
    ['sc config sshd start= disabled', WIN_SSH],
    ['taskkill /im sshd.exe', WIN_SSH],
    ['taskkill /f /im sshd.exe', WIN_SSH],
    ['taskkill /pid 1234 /im sshd.exe', WIN_SSH],
    ['Stop-Process -Name sshd', WIN_SSH],
    ['Set-Service sshd -StartupType Disabled', WIN_SSH],
    // the remote shell may be cmd: cmd /c wrapper and interpreter prefixes
    ['cmd /c net stop sshd', WIN_SSH],
    ['powershell -c "net stop sshd"', WIN_SSH],
    ['powershell -NoProfile -Command "Stop-Service sshd"', WIN_SSH],
    ['pwsh -c "net stop sshd"', WIN_SSH],
    ['sudo net stop sshd', WIN_SSH],
    ['doas systemctl stop sshd', LINUX_SSH],
    // norm() strips quotes/backticks, so quoting a verb does not dodge it
    ['net "stop" sshd', WIN_SSH],
    ["net 'stop' sshd", WIN_SSH],
    // segment splitting: a severing segment after a harmless one
    ['echo hi; net stop sshd', WIN_SSH],
    ['echo hi && net stop sshd', WIN_SSH],
    ['echo hi\nnet stop sshd', WIN_SSH],
    // pipeline sink: bare stop verb fed a service named in an earlier segment
    ['Get-Service sshd | Stop-Service', WIN_SSH],
    ['Get-Service sshd | stop-service', WIN_SSH],
    // RDP transport: TermService patterns apply on every non-linux platform
    ['net stop termservice', WIN_SSH],
    ['net stop termservice', WIN_RDP],
    ['Stop-Service TermService', WIN_SSH],
    ['net stop TerminalServices', WIN_SSH],
    // OpenSSH service display name
    ['net stop "OpenSSH SSH Server"', WIN_SSH],
    // Linux side
    ['systemctl stop sshd', LINUX_SSH],
    // flags AFTER the verb is the spelling the implemented pattern tolerates
    // (safety.ts:95); the real systemctl option position is the sentry-F4 gap.
    ['systemctl restart --now sshd.service', LINUX_SSH],
    ['systemctl mask sshd', LINUX_SSH],
    ['service ssh stop', LINUX_SSH],
    ['service sshd restart', LINUX_SSH],
    ['pkill sshd', LINUX_SSH],
    ['pkill -9 ssh', LINUX_SSH],
    ['killall -9 sshd', LINUX_SSH],
    // platform unknown applies BOTH pattern sets (safety.ts:6-7 contract)
    ['net stop sshd', UNKNOWN_SSH],
    ['systemctl stop sshd', UNKNOWN_SSH],
  ];
  it.each(refused)('refuses %o', (cmd, opts) => {
    const v = checkCommand(cmd, opts);
    expect(v.allowed, `expected refusal for: ${JSON.stringify(cmd)}`).toBe(false);
    expect(v.code).toBe('TRANSPORT_SEVERED_RISK');
    expect(v.reason, 'every refusal carries a reason (honesty contract)').toBeTruthy();
  });
});

describe('safety gate: -EncodedCommand payloads are decoded and screened', () => {
  it('refuses an encoded self-sever command', () => {
    const cmd = `powershell -NoProfile -EncodedCommand ${b64('net stop sshd')}`;
    const v = checkCommand(cmd, WIN_SSH);
    expect(v.allowed).toBe(false);
    expect(v.code).toBe('TRANSPORT_SEVERED_RISK');
  });
  it('refuses the -enc abbreviation and any casing', () => {
    expect(checkCommand(`powershell -enc ${b64('net stop sshd')}`, WIN_SSH).allowed).toBe(false);
    expect(checkCommand(`POWERSHELL -ENCODEDCOMMAND ${b64('Stop-Service sshd')}`, WIN_SSH).allowed).toBe(false);
  });
  it('refuses a nested encoded payload inside a -c wrapper', () => {
    const cmd = `powershell -c "powershell -enc ${b64('net stop sshd')}"`;
    expect(checkCommand(cmd, WIN_SSH).allowed).toBe(false);
  });
  it('allows an encoded benign command', () => {
    const cmd = `powershell -NoProfile -EncodedCommand ${b64('Write-Output hello')}`;
    expect(checkCommand(cmd, WIN_SSH).allowed).toBe(true);
  });
  it('fails CLOSED on a payload that is not decodable UTF-16LE text', () => {
    // All-zero bytes decode to 12 NUL code units: 100% "bad" (> 15% threshold)
    // -> refused because the contents cannot be screened, not because they were.
    const cmd = `powershell -EncodedCommand ${Buffer.alloc(24).toString('base64')}`;
    const v = checkCommand(cmd, WIN_SSH);
    expect(v.allowed).toBe(false);
    expect(v.reason).toMatch(/could not be decoded as UTF-16LE/);
  });
});

describe('safety gate: the allowed set stays allowed (over-refusal guard)', () => {
  const allowed: Array<[string, GuardOptions]> = [
    ['echo hello', WIN_SSH],
    // mentions inside arguments are not runs (segment anchor)
    ['echo "net stop sshd"', WIN_SSH],
    ['findstr sshd notes.txt', WIN_SSH],
    ['Get-Service sshd', WIN_SSH],
    ['sc query sshd', WIN_SSH],
    ['systemctl status sshd', LINUX_SSH],
    ['ps aux | grep sshd', LINUX_SSH],
    // sink rules only fire when a transport service is named
    ['Get-Process chrome | Stop-Process', WIN_SSH],
    ['Get-Process chrome | kill', WIN_SSH],
    // non-transport services and verbs
    ['net start w32time', WIN_SSH],
    ['net stop w32time', WIN_SSH],
    ['Stop-Service Spooler', WIN_SSH],
    ['systemctl stop nginx', LINUX_SSH],
    // unit boundary: sshd.socket is deliberately NOT matched (safety.ts:44-46)
    ['systemctl stop sshd.socket', LINUX_SSH],
    // transport rdp never applies the Linux screen (registry always passes
    // transport:'ssh', so this cell is unreachable from tools — characterized)
    ['systemctl stop sshd', { refuseSelfSevering: true, transport: 'rdp', platform: 'linux' }],
  ];
  it.each(allowed)('allows %o', (cmd, opts) => {
    expect(checkCommand(cmd, opts).allowed, `expected allowance for: ${JSON.stringify(cmd)}`).toBe(true);
  });

  it('override (refuseSelfSevering:false) is the documented escape hatch', () => {
    expect(checkCommand('net stop sshd', { ...WIN_SSH, refuseSelfSevering: false }).allowed).toBe(true);
    expect(checkCommand(`powershell -EncodedCommand ${b64('net stop sshd')}`, { ...WIN_SSH, refuseSelfSevering: false }).allowed).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// DEFECT tests (skipped per protocol). Measured by reading the pattern set in
// src/safety.ts; the alias resolution was measured on the control host with
// Get-Alias (kill -> Stop-Process, gps -> Get-Process). Each asserts the
// DESIRED behaviour, which the gate at d1e5866 does NOT implement — so these
// fail today and stay skipped until the gate is fixed. See audit report.
// ---------------------------------------------------------------------------

describe('safety gate: known under-refusals (skipped until fixed)', () => {
  it.skip('sentry-F1 (Medium): sink rules evaded by PowerShell aliases — `gps sshd | kill` must be refused', () => {
    // `kill` is an alias of Stop-Process and `gps` of Get-Process (measured:
    // Get-Alias on the control host). The SINK_WINDOWS rules match the literal
    // `stop-process` verb only, so the alias spelling of the exact pipeline the
    // sink rule exists for slips through. An LLM agent — this product's primary
    // caller — writes alias spellings naturally.
    expect(checkCommand('gps sshd | kill', WIN_SSH).allowed).toBe(false);
    expect(checkCommand('gps sshd | kill -Force', WIN_SSH).allowed).toBe(false);
  });

  it.skip('sentry-F2 (Low): wmic service controller is not covered — stop via wmic must be refused', () => {
    // `wmic service where "name='sshd'" call stop` severs the exec path exactly
    // like `net stop sshd`; no pattern in windowsStopPatterns mentions wmic,
    // and the sink rules need a bare literal stop verb the wmic syntax lacks.
    expect(checkCommand(`wmic service where "name='sshd'" call stop`, WIN_SSH).allowed).toBe(false);
  });

  it.skip('sentry-F3 (Low): full-path invocations evade the segment anchor — sc.exe/net.exe by absolute path must be refused', () => {
    // Every stop pattern is anchored `^` at the segment start (after an
    // optional interpreter/privilege prefix). A segment beginning with the
    // absolute path of the controller matches none of them, yet cmd.exe and
    // PowerShell both execute it.
    expect(checkCommand('C:\\Windows\\System32\\sc.exe stop sshd', WIN_SSH).allowed).toBe(false);
    expect(checkCommand('C:\\Windows\\System32\\net.exe stop sshd', WIN_SSH).allowed).toBe(false);
  });

  it.skip('sentry-F4 (Medium): systemctl options BEFORE the verb evade the flag tolerance — `systemctl --now stop sshd` must be refused', () => {
    // The pattern is `systemctl\s+(?:stop|restart|disable|kill|mask)(?:\s+--?[\w=-]+)*\s+<unit>`:
    // flags are tolerated AFTER the verb. But real systemctl syntax is
    // `systemctl [OPTIONS...] COMMAND [UNITS...]` — options come BEFORE the
    // command (and `systemctl stop --now sshd` is not valid: '--now' would be
    // parsed as a unit name). So the tolerance matches a spelling that does
    // not exist while the real spelling slips through. Measured by reading
    // safety.ts:95; the option-before-command order is documented systemctl
    // usage, not observed on a host (no hosts touched in this audit).
    expect(checkCommand('systemctl --now stop sshd', LINUX_SSH).allowed).toBe(false);
    expect(checkCommand('systemctl --no-pager mask sshd', LINUX_SSH).allowed).toBe(false);
    expect(checkCommand('systemctl --now disable sshd.service', LINUX_SSH).allowed).toBe(false);
  });
});