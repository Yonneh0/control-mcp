import { ControlError } from '../errors.js';

// Windows host administration helpers, run over the SSH transport. The remote
// login shell may be cmd.exe (Windows OpenSSH default), so every script is
// handed to PowerShell via `-EncodedCommand` (UTF-16LE base64): that removes
// all cmd/PowerShell quoting and newline hazards and is not subject to
// ExecutionPolicy. Callers run the returned command via the audited
// runChecked path; mutations read state back so success is measured, and the
// caller reports effective privilege.

export function encodePs(script: string): string {
  return Buffer.from(script, 'utf16le').toString('base64');
}

export function psCommand(script: string): string {
  return `powershell -NoProfile -NonInteractive -EncodedCommand ${encodePs(script)}`;
}

// Extract the first JSON array/object out of stdout (ConvertTo-Json output may
// be preceded by unrelated lines). Returns null when nothing parses, so the
// caller reports raw text rather than inventing a structure.
export function extractJson(stdout: string): unknown | null {
  const s = stdout.replace(/\r/g, '');
  // Try each opening bracket and find its MATCHING close by depth (string- and
  // escape-aware), so a valid payload followed by trailing text still parses —
  // JSON.parse of "…}\nDONE" fails, and the old whole-tail attempt lost it.
  for (let i = 0; i < s.length; i++) {
    if (s[i] !== '[' && s[i] !== '{') continue;
    const end = matchBracket(s, i);
    if (end === -1) continue;
    try {
      return JSON.parse(s.slice(i, end + 1));
    } catch {
      continue;
    }
  }
  return null;
}

function matchBracket(s: string, open: number): number {
  const openCh = s[open];
  const closeCh = openCh === '[' ? ']' : '}';
  let depth = 0;
  let inStr = false;
  let esc = false;
  for (let i = open; i < s.length; i++) {
    const c = s[i];
    if (inStr) {
      if (esc) esc = false;
      else if (c === '\\') esc = true;
      else if (c === '"') inStr = false;
      continue;
    }
    if (c === '"') {
      inStr = true;
    } else if (c === openCh) {
      depth++;
    } else if (c === closeCh) {
      if (--depth === 0) return i;
    }
  }
  return -1;
}

// ---- firewall -------------------------------------------------------------

const FIREWALL_PROFILES = ['Domain', 'Private', 'Public'];
function needProfile(name: string): string {
  if (!FIREWALL_PROFILES.includes(name)) {
    throw new ControlError('BAD_ARGS', `invalid firewall profile "${name}"`, { name, allowed: FIREWALL_PROFILES });
  }
  return name;
}
function needRuleName(name: string): string {
  if (name.includes("'") || name.includes('"') || name.length > 200) {
    throw new ControlError('BAD_ARGS', 'rule name must not contain quotes and must be <=200 chars', { name });
  }
  return name;
}

export function firewallStatusCommand(): string {
  return psCommand(
    `$ErrorActionPreference='Stop'
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Compress`,
  );
}

export function firewallSetProfileCommand(name: string, enabled: boolean): string {
  const p = needProfile(name);
  const on = enabled ? 'True' : 'False';
  // Write, then read the single profile back so the caller reports measured state.
  return psCommand(
    `$ErrorActionPreference='Stop'
Set-NetFirewallProfile -Name '${p}' -Enabled ${on}
Get-NetFirewallProfile -Name '${p}' | Select-Object Name,Enabled | ConvertTo-Json -Compress`,
  );
}

export function firewallAddRuleCommand(displayName: string, port: number, protocol: string): string {
  const n = needRuleName(displayName);
  if (!Number.isSafeInteger(port) || port < 1 || port > 65535) {
    throw new ControlError('BAD_ARGS', 'port must be 1..65535', { port });
  }
  if (protocol !== 'tcp' && protocol !== 'udp') {
    throw new ControlError('BAD_ARGS', 'protocol must be tcp or udp', { protocol });
  }
  return psCommand(
    `$ErrorActionPreference='Stop'
New-NetFirewallRule -DisplayName '${n}' -Direction Inbound -Action Allow -Protocol ${protocol} -LocalPort ${port} | Out-Null
Get-NetFirewallRule -DisplayName '${n}' | Select-Object DisplayName,Enabled,Direction,Action | ConvertTo-Json -Compress`,
  );
}

export function firewallRemoveRuleCommand(displayName: string): string {
  const n = needRuleName(displayName);
  // Idempotent removal with a verified read-back token.
  return psCommand(
    `$ErrorActionPreference='SilentlyContinue'
Remove-NetFirewallRule -DisplayName '${n}'
if (Get-NetFirewallRule -DisplayName '${n}') { 'STILL_PRESENT' } else { 'REMOVED' }`,
  );
}

// ---- defender -------------------------------------------------------------

export function defenderStatusCommand(): string {
  return psCommand(
    `$ErrorActionPreference='Stop'
$s = Get-MpComputerStatus
$p = Get-MpPreference
[PSCustomObject]@{
  RealTimeProtectionEnabled = $s.RealTimeProtectionEnabled
  AntivirusEnabled = $s.AntivirusEnabled
  AntispywareEnabled = $s.AntispywareEnabled
  AVSignatureVersion = $s.AntivirusSignatureVersion
  AVSignatureLastUpdated = $s.AntivirusSignatureLastUpdated
  QuickScanOverdue = $s.QuickScanOverdue
  FullScanOverdue = $s.FullScanOverdue
  DisableRealtimeMonitoring = $p.DisableRealtimeMonitoring
} | ConvertTo-Json -Compress`,
  );
}

export function defenderRealtimeSetCommand(on: boolean): string {
  // Real-time monitoring is expressed inversely (Disable flag). Read the
  // boolean back afterwards so the tool can say whether it actually changed.
  const disable = on ? '$false' : '$true';
  return psCommand(
    `$ErrorActionPreference='Stop'
Set-MpPreference -DisableRealtimeMonitoring ${disable}
(Get-MpComputerStatus).RealTimeProtectionEnabled`,
  );
}

export function defenderSignatureUpdateCommand(): string {
  return psCommand(
    `$ErrorActionPreference='Stop'
Update-MpSignature | Out-Null
(Get-MpComputerStatus).AntivirusSignatureVersion`,
  );
}

// ---- windows update -------------------------------------------------------

export function updateStatusCommand(): string {
  // COM searcher gives pending updates without an external module; the query
  // touches the network so callers give it a generous timeout. usoclient
  // presence is reported so trigger availability is known, not assumed.
  return psCommand(
    `$ErrorActionPreference='Continue'
$usoc = Test-Path (Join-Path $env:SystemRoot 'System32\\usoclient.exe')
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $sr = $s.CreateUpdateSearcher()
  $r = $sr.Search('IsInstalled=0')
  $need = @($r.Updates | Where-Object { (-not $_.IsInstalled) -and (-not $_.IsHidden) })
  [PSCustomObject]@{
    PendingCount = $need.Count
    Usoclient = $usoc
    Top = @($need | Select-Object -First 8 | ForEach-Object { $_.Title })
  } | ConvertTo-Json -Compress
} catch {
  [PSCustomObject]@{ error = $_.Exception.Message; Usoclient = $usoc } | ConvertTo-Json -Compress
}`,
  );
}

const USO_ACTION: Record<string, string> = {
  scan: 'StartScan',
  download: 'StartDownload',
  install: 'StartInstall',
};
export function updateTriggerCommand(kind: string): string {
  // Own-property lookup only. `USO_ACTION[kind]` resolves through the prototype
  // chain, so kind='toString'/'constructor'/'__proto__' came back truthy, passed
  // the `if (!verb)` allowlist check and reached the command line (`usoclient
  // toString`, `usoclient [object Object]`, the constructor's source text).
  const verb = Object.prototype.hasOwnProperty.call(USO_ACTION, kind) ? USO_ACTION[kind] : undefined;
  if (!verb) throw new ControlError('BAD_ARGS', `unknown update action "${kind}"`, { kind, allowed: Object.keys(USO_ACTION) });
  // usoclient verbs are asynchronous: they kick the Update session and return.
  // Success is "triggered", verified separately via updateStatusCommand.
  return psCommand(`usoclient ${verb}\nWrite-Output "USO_EXIT=$LASTEXITCODE"`);
}

// ---- services --------------------------------------------------------------

// Service names reach PowerShell inside single-quoted literals. A printable name
// is inert there EXCEPT for control characters: CR/LF/tab (and any other <0x20)
// cannot appear in a real service name and would splice script into the quoted
// argument, so they are refused outright rather than escaped. Embedded single
// quotes are escaped by doubling ('' is PowerShell's only escape inside '...').
function needServiceName(name: string): string {
  if (typeof name !== 'string' || name.trim() === '') {
    throw new ControlError('BAD_ARGS', 'service name must not be empty', { name });
  }
  if (name.length > 200) {
    throw new ControlError('BAD_ARGS', 'service name must be <=200 chars', { name: name.slice(0, 64) });
  }
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      throw new ControlError('BAD_ARGS', `service name must not contain control characters (char code ${c})`, { name: name.slice(0, 64) });
    }
  }
  return name.replace(/'/g, "''");
}

// Services that carry the transport the operator is riding: sshd/ssh-agent carry
// the SSH path; TerminalService (RDP) and WinRM carry the other remote paths that
// may host a control session. The registry handler refuses stop/restart/start on
// these BEFORE running anything — a control-path service is refused per service,
// not per verb (start included; the generic safety regexes cover only literal
// `Stop-Service <name>` shapes).
export const SELF_SEVER_SERVICES: readonly string[] = ['sshd', 'ssh-agent', 'termservice', 'terminalservices', 'winrm'];

export function isSelfSeverService(name: string): boolean {
  return SELF_SEVER_SERVICES.includes(name.trim().toLowerCase());
}

// Status snapshot. StartType is joined from one Get-CimInstance Win32_Service
// pass because Get-Service has no StartType on Windows PowerShell 5.1.
// The CIM property is StartMode, NOT StartType: Win32_Service has no StartType
// property at all, so on PS 5.1 `-Property Name,StartType` is not merely empty —
// it is an INVALID QUERY (HRESULT 0x80041017). Under this builder's
// SilentlyContinue that error is swallowed, the map stays empty, every row joins
// null and the tool prints StartType=unknown for services whose start type is
// perfectly readable. StartMode is the real string property; its value is passed
// through exactly as CIM reports it ("Auto"/"Manual"/"Disabled", plus "Boot"/
// "System" for driver services and "Unknown" for a few — all measured live),
// with no invented mapping onto the Get-Service enum name.
// Status is stringified because PS 5.1 serializes the ServiceController Status
// enum as a raw integer (measured: Select Name,Status → {"Name":"W32Time","Status":1}).
// NOTE on the array guarantee: piping @(...) to ConvertTo-Json does NOT keep a
// single result array-wrapped (PS3+ unwraps one pipeline item) and an empty
// pipeline emits nothing, so the builder uses -InputObject plus an explicit '[]'
// — "always an array" is measured by construction, not asserted.
export function serviceStatusCommand(name?: string, state?: 'running' | 'stopped'): string {
  const nameArg = name === undefined || name === '' ? '' : ` -Name '${needServiceName(name)}'`;
  const stateFilter =
    state === 'running' ? " | Where-Object { $_.Status -eq 'Running' }"
    : state === 'stopped' ? " | Where-Object { $_.Status -eq 'Stopped' }"
    : '';
  return psCommand(
    `$ErrorActionPreference='SilentlyContinue'
$starts = @{}
Get-CimInstance Win32_Service -Property Name,StartMode | ForEach-Object { $starts[$_.Name] = $_.StartMode }
$out = @(Get-Service${nameArg}${stateFilter} | Select-Object Name,DisplayName,@{n='Status';e={$_.Status.ToString()}},@{n='StartType';e={$starts[$_.Name]}})
if ($out.Count -eq 0) { '[]' } else { ConvertTo-Json -Compress -InputObject $out }`,
  );
}

// Start/stop/restart, then ALWAYS read the service back: the script ends with
// the measured Name/DisplayName/Status/StartType JSON. A failed change raises a
// terminating error ($ErrorActionPreference='Stop') → exit code != 0, which the
// registry surfaces; the caller still compares the read-back Status. StartType
// comes from one CIM pass (StartMode — see above; the old StartType pass was a
// terminating Invalid query here, which made the tool report a SUCCESSFUL change
// as a failure because the read-back aborted).
//
// The target is resolved by EXACT name and bound with -InputObject, never by
// `-Name` on the mutating cmdlet: Get-Service -Name wildcard-matches on PS 5.1
// (measured: -Name 'W32*' → 1 hit, -Name '[W]32Time' → 1 hit), so a name
// containing * ? [ ] would let one stop hit services nobody named — including
// the ssh path via `sshd*`, which the exact-name self-sever guard cannot see.
// -Name still does the cheap lookup, Where-Object -eq keeps it exact, and the
// guard runs BEFORE the verb, so "nothing was changed" is provable, not hoped.
export function serviceChangeCommand(name: string, action: 'start' | 'stop' | 'restart'): string {
  const esc = needServiceName(name);
  const verb = action === 'start' ? 'Start-Service' : action === 'stop' ? 'Stop-Service' : 'Restart-Service';
  return psCommand(
    `$ErrorActionPreference='Stop'
$svc = @(Get-Service -Name '${esc}' | Where-Object { $_.Name -eq '${esc}' })
if ($svc.Count -ne 1) { Write-Error "win_maintenance: the ${action} target did not resolve to exactly one service by exact name (matched $($svc.Count)) - nothing was changed" }
${verb} -InputObject $svc[0]
$rb = @(Get-Service -Name '${esc}' | Where-Object { $_.Name -eq '${esc}' })
if ($rb.Count -ne 1) { Write-Error "win_maintenance: ${action} ran but the service is not readable afterwards (matched $($rb.Count)) - read-back unverified" }
$ci = @(Get-CimInstance Win32_Service -Property Name,StartMode | Where-Object { $_.Name -eq '${esc}' })
[PSCustomObject]@{ Name = $rb[0].Name; DisplayName = $rb[0].DisplayName; Status = $rb[0].Status.ToString(); StartType = $(if ($ci.Count -gt 0) { $ci[0].StartMode } else { $null }) } | ConvertTo-Json -Compress`,
  );
}

// ---- historical event query ------------------------------------------------

// On-demand bounded Get-WinEvent (distinct from the monitor tool's start action, which only ever
// reports NEW events after its baseline). Levels: Critical=1, Error=2,
// Warning=3, Info=4, Verbose=5. The payload is emitted as base64-of-UTF8 exactly
// like monitor.ts's WIN_PS_QUERY, because event Messages carry arbitrary unicode
// and the SSH console text encoding cannot be trusted to carry ConvertTo-Json
// output intact. When nothing matches, Get-WinEvent writes NOTHING to stdout —
// decodeWinEventJson turns that into [] (genuinely no events), never an error.
export function eventQueryCommand(logName: string, levels: number[], count: number): string {
  if (typeof logName !== 'string' || !/^[A-Za-z0-9 ./_-]{1,128}$/.test(logName)) {
    throw new ControlError('BAD_ARGS', 'logName must match /^[A-Za-z0-9 ./_-]{1,128}$/ (letters, digits, space, dot, slash, underscore, hyphen — enough for ETW channel names like Microsoft-Windows-PowerShell/Operational; quotes/$/backtick are refused)', { logName });
  }
  if (!Array.isArray(levels) || levels.length === 0 || !levels.every((l) => Number.isSafeInteger(l) && l >= 1 && l <= 5)) {
    throw new ControlError('BAD_ARGS', 'levels must be a non-empty subset of [1,2,3,4,5] (Critical=1,Error=2,Warning=3,Info=4,Verbose=5)', { levels });
  }
  if (!Number.isSafeInteger(count) || count < 1 || count > 200) {
    throw new ControlError('BAD_ARGS', 'count must be an integer 1..200', { count });
  }
  return psCommand(
    `$ErrorActionPreference='SilentlyContinue'
Get-WinEvent -FilterHashtable @{LogName='${logName}'; Level=${levels.join(',')}} -MaxEvents ${count} -ErrorAction SilentlyContinue | Select-Object TimeCreated,Id,Level,ProviderName,Message | ConvertTo-Json -Compress | ForEach-Object { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($_)) }`,
  );
}

// Mirror of monitor.ts's decodeWinStdout, but the failure mode is HONEST:
// '' → [] (the command ran and matched nothing — a real answer), while text that
// is not valid base64-of-JSON → null so the caller reports REMOTE_ERROR instead
// of quietly claiming zero events for a command that actually failed.
export function decodeWinEventJson(stdout: string): unknown[] | null {
  const b64 = stdout.trim().replace(/\s+/g, '');
  if (!b64) return [];
  // Buffer.from(.,'base64') drops invalid characters rather than throwing, so a
  // plain error message decodes to mojibake and fails the JSON.parse below.
  let text = Buffer.from(b64, 'base64').toString('utf8');
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  const json = text.trim();
  if (!json) return null;
  try {
    const parsed: unknown = JSON.parse(json);
    if (Array.isArray(parsed)) return parsed;
    if (parsed !== null && typeof parsed === 'object') return [parsed];
    return null;
  } catch {
    return null;
  }
}
