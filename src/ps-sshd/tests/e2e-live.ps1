# Non-destructive live end-to-end test for ps-sshd.
#
# Everything this script touches is isolated under e2e-only names:
#   * scheduled task : ps-sshd-e2e        (never "ps-sshd")
#   * listen port    : 2224               (never 2222)
#   * state dir      : C:\ProgramData\ps-sshd-e2e (never C:\ProgramData\ps-sshd)
#   * program dir    : %TEMP%\ps-sshd-e2e-<stamp>\bin   (never Program Files)
#   * client keys    : %TEMP%\ps-sshd-e2e-<stamp>\ssh*  (never ~/.ssh)
#
# It refuses to run while production artifacts exist (C:\ProgramData\ps-sshd
# or port 2222 in use) unless -AllowProductionOverride is passed; even then it
# only ever touches the isolated names above. It never stops, replaces, or
# deletes anything belonging to the production "ps-sshd" task.
#
# Phases: A serve-as-current-user (keygen, exec, exit code, ACL, shell session,
# audit) -> B install as SYSTEM task (task registration, SYSTEM exec, shell)
# -> uninstall --purge (task/state/program/firewall removed). Prints
# "E2E PASSED" at the end; exits nonzero on the first failed assertion.
param(
    [switch]$AllowProductionOverride,
    [int]$Port = 2224,
    [string]$TaskName = 'ps-sshd-e2e',
    [string]$StateBase = 'C:\ProgramData\ps-sshd-e2e'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$exe = Join-Path $root 'build\Release\ps-sshd.exe'
$ssh = Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
if (-not (Test-Path $exe)) { throw "missing $exe - build first" }
if (-not (Test-Path $ssh)) { throw "missing OpenSSH client $ssh" }

# --- production guard ---------------------------------------------------------
$prodState = 'C:\ProgramData\ps-sshd'
$prodStateExists = Test-Path $prodState
$prodPortBusy = [bool](Test-NetConnection -ComputerName 127.0.0.1 -Port 2222 -WarningAction SilentlyContinue -InformationLevel Quiet)
if ($prodStateExists -or $prodPortBusy) {
    if (-not $AllowProductionOverride) {
        throw ("production ps-sshd artifacts present (state dir $prodState exists: $prodStateExists; port 2222 busy: $prodPortBusy). " +
               "This script only touches $TaskName/:$Port/$StateBase, but refuses to run beside a live install by default. " +
               "Pass -AllowProductionOverride to proceed with the isolated names.")
    }
    Write-Host "NOTE: production artifacts present (state=$prodStateExists, port2222=$prodPortBusy); proceeding under -AllowProductionOverride with isolated names only."
}

# --- our own isolation guards ------------------------------------------------
if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
    throw "stale scheduled task '$TaskName' exists from an earlier run; remove it manually before re-running e2e"
}
$portBusy = [bool](Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -WarningAction SilentlyContinue -InformationLevel Quiet)
if ($portBusy) { throw "port $Port is already in use; free it before running e2e" }
# $StateBase is e2e-owned namespace; wipe any leftovers so the run is repeatable.
if (Test-Path $StateBase) { Remove-Item -Recurse -Force $StateBase }

$work = Join-Path $env:TEMP ("ps-sshd-e2e-" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
New-Item -ItemType Directory -Force -Path $work | Out-Null
$stateA = Join-Path $StateBase 'a'
$stateB = Join-Path $StateBase 'b'
$progB = Join-Path $work 'bin'
New-Item -ItemType Directory -Force -Path $stateA | Out-Null

$script:failures = 0
function Check($cond, $label) {
    if ($cond) { Write-Host "  ok   - $label" }
    else { Write-Host "  FAIL - $label"; $script:failures++ }
}

function Invoke-Ssh([int]$port, [string]$key, [string]$command) {
    $sshArgs = @('-p', "$port", '-i', $key, '-o', 'StrictHostKeyChecking=no',
                 '-o', 'UserKnownHostsFile=NUL', '-o', 'BatchMode=yes',
                 '-o', 'ConnectTimeout=5')
    # ssh writes progress/warnings to stderr; under EAP=Stop that would abort
    # the script on a mere notice, so relax it for the duration of the call.
    $sshArgs += @('e2e@127.0.0.1', $command)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = & $ssh $sshArgs 2>&1
    $code = $LASTEXITCODE
    $ErrorActionPreference = $prev
    # known-hosts/close notices go to stderr; keep them out of content assertions
    $out = @($out | Where-Object { $_ -notmatch '^(Warning: Permanently added|Connection to .* closed by remote host)' })
    return [pscustomobject]@{ Code = $code; Text = ($out -join "`n") }
}

Write-Host '== phase A: serve as current user =='
& $exe keygen --host --state-dir $stateA | Out-Null
Check ($LASTEXITCODE -eq 0) 'host key generated'
Check (Test-Path (Join-Path $stateA 'host_ed25519.pem')) 'host key file on disk'

$sshA = Join-Path $work 'sshA'
New-Item -ItemType Directory -Force -Path $sshA | Out-Null
$clientPriv = Join-Path $sshA 'e2e-a'
$wrongPriv = Join-Path $sshA 'e2e-a-wrong'
& $exe keygen --key-name e2e-a --ssh-dir $sshA | Out-Null
Check ($LASTEXITCODE -eq 0) 'client key generated (temp ssh dir, not ~/.ssh)'
& $exe keygen --key-name e2e-a-wrong --ssh-dir $sshA | Out-Null
Check ($LASTEXITCODE -eq 0) 'wrong key generated'

$pub = Get-Content "$clientPriv.pub" -Raw
Set-Content -Path (Join-Path $stateA 'authorized_keys') -Value $pub.TrimEnd() -NoNewline
Add-Content -Path (Join-Path $stateA 'authorized_keys') -Value ''

# Use .NET Process.Start: Start-Process goes through ShellExecute, which pops
# an "unsigned publisher" warning for our (dev-untested) exe.
$psi = New-Object System.Diagnostics.ProcessStartInfo
$psi.FileName = $exe
$psi.Arguments = "serve --port $Port --state-dir `"$stateA`""
$psi.UseShellExecute = $false
$psi.CreateNoWindow = $true
$serve = [System.Diagnostics.Process]::Start($psi)
$listening = $false
for ($i = 0; $i -lt 25 -and !$listening; $i++) {
    Start-Sleep -Milliseconds 200
    $listening = Test-NetConnection -ComputerName 127.0.0.1 -Port $Port -WarningAction SilentlyContinue -InformationLevel Quiet
}
Check $listening 'serve is listening'
Check (-not $serve.HasExited) 'serve process alive'

$r = Invoke-Ssh $Port $clientPriv 'Write-Output hello-from-ps-sshd'
Check ($r.Code -eq 0 -and $r.Text -match 'hello-from-ps-sshd') "exec works (exit $($r.Code))"
Check (($r.Text -split "`n" | Where-Object { $_ -match 'hello-from-ps-sshd' }).Count -ge 1) 'output captured as a line'

$r = Invoke-Ssh $Port $clientPriv 'exit 3'
Check ($r.Code -eq 3) "exit code propagates (got $($r.Code))"

$r = Invoke-Ssh $Port $clientPriv 'Write-Output ([System.Environment]::UserName)'
Check ($r.Text -match [regex]::Escape($env:USERNAME)) 'runs as the serving user'

$r = Invoke-Ssh $Port $wrongPriv 'Write-Output should-not-run'
Check ($r.Code -ne 0 -and $r.Text -notmatch 'should-not-run') 'unauthorized key rejected'

$pw = $prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$pwOut = & $ssh -p "$Port" -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o BatchMode=yes -o PreferredAuthentications=password -o PubkeyAuthentication=no e2e@127.0.0.1 'whoami' 2>&1
$pwCode = $LASTEXITCODE
$ErrorActionPreference = $prev
Check ($pwCode -ne 0) 'password auth refused'

# interactive shell session (no command => server opens a shell over stdin/stdout)
$shellIn = "Write-Output shell-phase-ok`r`nexit`r`n"
$prev = $ErrorActionPreference
$ErrorActionPreference = 'Continue'
$shellOut = $shellIn | & $ssh -T -p "$Port" -i $clientPriv -o StrictHostKeyChecking=no -o UserKnownHostsFile=NUL -o BatchMode=yes -o ConnectTimeout=5 e2e@127.0.0.1 2>&1
$shellText = ($shellOut -join "`n")
$ErrorActionPreference = $prev
Check ($shellText -match 'shell-phase-ok') 'shell session executes stdin commands'

Stop-Process -Id $serve.Id -Force -ErrorAction SilentlyContinue
$serve.WaitForExit()
Start-Sleep -Seconds 1
$audit = Get-Content (Join-Path $stateA 'audit.log') -Raw
Check ($audit -match 'auth_success') 'audit records successful auth'
Check ($audit -match 'auth_key_unknown|auth_probe_rejected') 'audit records rejected attempts'
Check ($audit -match 'session_finished') 'audit records finished sessions'

Write-Host '== phase B: install as SYSTEM task =='
$env:PS_SSHD_CI = '1'
$installOut = & $exe install --port "$Port" --state-dir "$stateB" --task-name "$TaskName" --program-dir "$progB" --ssh-dir (Join-Path $work 'sshB') 2>&1 | Out-String
Check ($LASTEXITCODE -eq 0) 'install exited 0'
Remove-Item Env:PS_SSHD_CI
$installKey = $null
if ($installOut -match 'auth private key\s*:\s*(\S+)') { $installKey = $Matches[1] }
Check ($null -ne $installKey -and (Test-Path $installKey)) 'install generated an auth key we can use'

Start-Sleep -Seconds 2
# Only processes whose image lives in our isolated program dir count as "ours";
# never match by bare process name (the production server shares it).
$proc = Get-Process ps-sshd -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$progB*" } | Select-Object -First 1
Check ($null -ne $proc) 'ps-sshd process running from isolated program dir'
if ($proc) {
    $owner = (Get-CimInstance Win32_Process -Filter "ProcessId=$($proc.Id)" | Invoke-CimMethod -MethodName GetOwner).User
    Check ($owner -eq 'SYSTEM') "process owner is SYSTEM (got $owner)"
}
$schTask = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Check ($null -ne $schTask) "task '$TaskName' registered"
Check ($null -ne $schTask -and $schTask.Principal.UserId -eq 'SYSTEM') 'task principal is SYSTEM'
# Incident pin: the task command line must carry --state-dir, or an isolated
# install's SYSTEM service silently runs against the production state dir.
$xmlOut = & schtasks /Query /TN $TaskName /XML 2>&1 | Out-String
Check ($xmlOut -match '--state-dir') 'task command carries --state-dir (incident pin)'

$r = Invoke-Ssh $Port $installKey 'whoami'
Check ($r.Code -eq 0 -and $r.Text -match 'nt authority\\system') "session runs as SYSTEM (got $($r.Text.Trim()))"
$r = Invoke-Ssh $Port $installKey 'Get-Date -Format yyyy'
Check ($r.Text -match '^\d{4}$') 'powershell executes over ssh'

$fp = & $exe fingerprint --state-dir "$stateB" | Out-String
Check ($fp -match 'SHA256:') 'fingerprint mode works'

Write-Host '== cleanup =='
& $exe uninstall --purge --state-dir "$stateB" --task-name "$TaskName" --program-dir "$progB"
Check ($LASTEXITCODE -eq 0) 'uninstall exited 0'
Start-Sleep -Seconds 1
$leftover = Get-Process ps-sshd -ErrorAction SilentlyContinue | Where-Object { $_.Path -like "$progB*" }
Check ($null -eq $leftover) 'process gone after uninstall'
Check ($null -eq (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue)) 'task removed'
Check (-not (Test-Path "$stateB")) 'state purged'
Check (-not (Test-Path "$progB")) 'program dir purged'
$fw = & netsh advfirewall firewall show rule name="$TaskName" 2>&1 | Out-String
Check ($fw -notmatch 'ps-sshd-e2e' -or $fw -match 'No rules match') 'firewall rule removed'

Remove-Item -Recurse -Force $StateBase -ErrorAction SilentlyContinue
Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue

if ($script:failures -gt 0) { Write-Host "E2E FAILED: $($script:failures)"; exit 1 }
Write-Host 'E2E PASSED'
exit 0