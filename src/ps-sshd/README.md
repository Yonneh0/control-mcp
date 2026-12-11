# ps-sshd

A small Windows service that gives **control-mcp** (and only control-mcp) authenticated
PowerShell access to a machine, the way an SSH server gives shell access to a Unix box.

It behaves like a minimal `sshd`:

- listens on a TCP port (default `2222`)
- accepts **public-key authentication only** (no passwords, ever)
- maps each SSH session to PowerShell:
  - `exec` requests run one command in a fresh `powershell.exe -NonInteractive` process
  - `shell` requests get a persistent redirected-stdio PowerShell session
- writes a JSON-Lines audit log of every connection, auth attempt, and session

The same executable is the installer: run it once as an administrator and it installs
itself as a Task Scheduler job running as **SYSTEM**, starts immediately, and shows a
dialog with the client key material control-mcp needs.

## Building

Requirements: Visual Studio 2022 (MSVC), CMake ≥ 3.24, internet access for vcpkg.

```powershell
# 1. fetch libssh + openssl (static, x64-windows-static) into vendor/
powershell -NoProfile -ExecutionPolicy Bypass -File .\fetch-deps.ps1

# 2. configure + build
cmake -B build -DCMAKE_TOOLCHAIN_FILE=vendor\vcpkg\scripts\buildsystems\vcpkg.cmake -DVCPKG_TARGET_TRIPLET=x64-windows-static
cmake --build build --config Release
```

Artifacts land in `build\Release\`: `ps-sshd.exe` (the product) and `ps-sshd-tests.exe`
(unit tests). `vendor/`, `build/`, and `test-runs/` are gitignored; `fetch-deps.ps1`
recreates `vendor/` from scratch.

**Build hygiene:** stop any running `ps-sshd serve` before relinking — a running
process locks `build\Release\ps-sshd.exe`, so the link fails with LNK1104 while
the test executable still rebuilds green. After building, verify the exe's
timestamp/size actually changed; a build that silently left the old exe in place
runs the stale binary.

### Tests

```powershell
.\build\Release\ps-sshd-tests.exe           # unit tests (no privileges needed)
.\build\Release\bridge-shell-test.exe hang  # F6/F7 kill regression (no privileges)
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\e2e-live.ps1 -AllowProductionOverride
```

`e2e-live.ps1` is non-destructive: everything runs under isolated names — task
`ps-sshd-e2e`, port `2224`, state `C:\ProgramData\ps-sshd-e2e`, program dir and
client keys under `%TEMP%` (never `~/.ssh`). Phase A serves as the current user
(exec, exit codes, identity, key rejection, password rejection, shell session,
audit log); phase B installs for real as SYSTEM (task principal, process owner,
`whoami` over SSH); cleanup runs `uninstall --purge` and verifies task, state,
program dir, and firewall rule are gone. The script refuses to run while
production artifacts exist (`C:\ProgramData\ps-sshd` or port 2222 busy) unless
`-AllowProductionOverride` is passed, and it never touches the production task,
port, state dir, or `~/.ssh`. The install/uninstall phases need elevation; a
passing run prints `E2E PASSED`.

## Usage

```
ps-sshd install    [--port N] [--state-dir D] [--task-name T] [--program-dir D] [--ssh-dir D] ...
ps-sshd uninstall  [--purge] [--state-dir D] [--task-name T] [--program-dir D]
ps-sshd upgrade    [--state-dir D] [--task-name T] [--program-dir D] [--port N]
ps-sshd serve      [--port N] [--bind ADDR] [--state-dir D] [--timeout-ms N]
ps-sshd keygen     [--state-dir D] [--key-name N] [--ssh-dir D] [--host] [--replace-key]
ps-sshd keygc      [--state-dir D] [--ssh-dir D] [--apply]
ps-sshd status     [--state-dir D] [--task-name T]
ps-sshd fingerprint [--state-dir D]
```

`--state` is accepted as an alias of `--state-dir`. `--task-name` renames the
scheduled task *and* its firewall rule (default `ps-sshd`); `--program-dir` and
`--ssh-dir` relocate the installed exe and the client-key area — both exist for
isolated installs (the e2e test) and default to
`%ProgramFiles%\ps-sshd` / `%USERPROFILE%\.ssh`.

To update a deployed service use `ps-sshd upgrade` (never re-run `install`): it swaps only the binary and never touches keys, trust state, firewall, or task definitions.

`install` refuses to run unless elevated: it relaunches itself through UAC
(`runas`) and the elevated copy does the work. Under CI (`PS_SSHD_CI=1`) the dialog
is replaced by stdout reporting, which is what the e2e test uses.

### What install does

1. copies the running exe to `C:\Program Files\ps-sshd\` and hardens its ACL to
   SYSTEM+Administrators. There is deliberately no fallback location: a SYSTEM
   executable must not land somewhere a standard user can write, so a failed
   copy fails the install (`--program-dir` overrides for isolated installs)
2. creates/loads the host key `%ProgramData%\ps-sshd\host_ed25519.pem`
   (never silently rotated — deleting the state dir is the way to rotate)
3. generates the **client key** `%USERPROFILE%\.ssh\<COMPUTERNAME>-<yyyyMMdd>-secret`
   (ed25519, OpenSSH format, `_2`… suffix on name collision; `--replace-key` to
   overwrite; `--ssh-dir` overrides the whole area) and appends its public half
   to **both** `%USERPROFILE%\.ssh\authorized_keys` and the state
   `authorized_keys`
4. adds a Windows Firewall rule named after the task (default `ps-sshd`) scoped
   to the installed exe
5. registers Task Scheduler job `ps-sshd`: `ONSTART`, run as SYSTEM, highest
   privileges, `serve --port N --state-dir <state>` (the state dir is passed
   explicitly so isolated installs can never fall back onto production state),
   then starts it immediately and verifies the port is listening
6. shows a dialog (or prints, in CI mode) with the private key path, a button to
   open it, a button to open the `.ssh` folder, and a button to copy the public key

The closing dialog states plainly that **control-mcp needs the private key file**
to reach this machine; that file is the credential.

### Key model

- Server trusts a fixed set of public keys read from the state `authorized_keys`
  (OpenSSH format). Authentication succeeds only for a key whose SHA-256 blob
  hash is in that set **and** whose signature verifies.
- The install-time client key is named `<hostname>-<date>-secret` so several
  installs/machines are distinguishable in `~/.ssh`.
- `keygc` triages those keypairs against the state trust set: dry-run prints
  KEEP/DELETE verdicts; `--apply` deletes orphaned keypairs and prunes stale
  `ps-sshd@` lines from the user + state `authorized_keys` (`.bak` backups first).
  Entries in `~/.ssh` that are not managed keypairs are reported as IGNORED with the
  expected name shape, rather than skipped silently.
- Password auth and empty auth are hard-denied and audited.
- `authorized_keys` OPTION fields (`command="..."`, `from="..."`, expiry, …)
  are parsed and carried but **not enforced**: every authorized key gets the
  full capability set (exec, shell, sftp) regardless of options. Treat the
  file as a plain trust list. (Documented deviation — audit cycle 1, S6.)

## Audit log

`<state>\audit.log`, one JSON object per line: `connection_established`,
`conn_preauth_failed` (`stage=kex` or `stage=early_disconnect`; best-effort —
libssh exposes no client identity before authentication completes, so these
carry the error string only), `conn_closed_client`, `conn_closed_idle` (idle
reclaim, see below), the auth family `auth_probe_ok` / `auth_probe_rejected` /
`auth_success` / `auth_key_unknown` / `auth_state_rejected` /
`auth_password_denied` / `auth_hash_failed` / `auth_state_unreadable` (the last
one: the trust file was missing or unreadable — auth still denies, but the
trail distinguishes "no keys match" from "broken trust state"), `exec_request`,
`shell_request`,
`session_finished` (with exit code and timeout flag), `exec_output_truncated`
(`stream` is `stdout` or `stderr` — one line per truncated stream, never
merged; `dropped_bytes`, `cap_bytes`; each exec stream is capped at 16 MiB of
accumulated output — the exit code is never affected),
`channel_request_rejected` (`kind` is `exec` or `shell`), `subsystem_open` /
`subsystem_open_failed` (sftp subsystem start — open audited when the server
object was created, failed when it was not), `subsystem_rejected`,
`accept_error` (rate-limited to one per 5 s; the accept loop backs off 100 ms
on failure), and the SFTP family `sftp_op` (every operation, carrying the
mapped error string whenever the status is not OK), `sftp_error`,
`sftp_read_error`, `sftp_protocol_error`. Appended; rotated to
`audit.log.old` at 10 MiB (one generation kept, the previous `.old` is
overwritten). Rotation is best-effort: if the rename fails (e.g. `.old` held
open by another process) it retries once and then keeps appending past the
bound, with one loud line per process so the condition stays visible.

**When an audit write fails headless (PS-SSHD-Loud).** The deployed process
runs as a Task Scheduler SYSTEM task with no console and no debugger, so
`fprintf(stderr, …)` and `OutputDebugStringA` — the "loud line" above — are
invisible in that configuration (the crash filter in `server.cpp` gives up on
an invalid stderr handle for exactly this reason). Audit-append and
rotation-failure paths therefore also write, one-shot per process:

1. the **Windows Application event log**, source `ps-sshd`, event ID **100**,
   ERROR level (created via `RegisterEventSourceW`, which works as SYSTEM;
   if source registration fails — e.g. an unprivileged dev run — this is
   skipped silently); and
2. a **sentinel file** next to the audit log:
   `<state>\audit-failure.flag`, overwritten each run, carrying what failed,
   the audit-log path, the last error captured at report time (if any — 0
   does not mean "no error occurred"; it means nothing was captured on that
   path), and whether the event-log write succeeded. Its presence means the
   trail may be incomplete; delete it only after diagnosing.

**Serve-startup failures take the same event-log path** (no sentinel file —
that one is specific to a broken audit trail): config resolution, job-object
setup, host-key loading, `ssh_init`, bind/listen failures, an invalid
`PS_SSHD_IDLE_GRACE_MS`, and an `ssh_new()` allocation failure each write one
entry through `report_startup_failure` (same source and event ID; the message
text distinguishes them). Before this, every one of those was a stderr-only
warning — invisible in the deployed configuration.

If the disk is so full that even the sentinel cannot be written, only the
(stderr) attempt remains — and that is invisible headless. Stated, not
hidden. Source-only caveat: this code is UNCOMPILED (no toolchain in the
audit environment); the `RegisterEventSourceW`/`ReportEventW`/`CloseEventLog`
usage must be verified at the first real build.

### First real build must exercise (event-log channel)

Reading cannot answer these; they are runtime questions the first real build
must settle, and until then the honest status of the whole channel is
"unexercised":

1. **`ReportEventW` argument order.** The call was fixed by reading against
   the SDK signature (`dwDataSize = 0`, message array in `lpStrings`, NULL
   `lpRawData` valid when `dwDataSize` is 0) — the earlier form passed the
   `const wchar_t**` into the `DWORD` slot, a hard compile error. Compile
   proves it; nothing else does.
2. **Event ID 100 with no registered message file.** Without a message-file
   resource, Event Viewer renders a "description not found"-style line with
   our text in the insert strings. Fine for an internal signal, or register a
   message file — decide at first build, not from here.
3. **Unregistered source on a clean machine.** `RegisterEventSourceW` creates
   the source key on first use when the caller has the rights (SYSTEM does);
   whether an unregistered-source `ReportEventW` fails cleanly — and whether
   the sentinel fallthrough actually triggers — is genuinely unknown from
   reading. Exercise it as a non-privileged user.
4. **Sentinel path derivation** against the real (absolute) state dir, and
   the sentinel's "last error at report time, if any" field reading
   sensibly on a real failure.

## control-mcp pairing

Point control-mcp's SSH transport at `host:2222` (or whatever `--port` you chose)
with user `e2e`-style any username (the server does not check usernames against
anything; the key is the identity) and the private key file from the dialog.
Everything control-mcp sends over exec runs as SYSTEM; treat the key accordingly
(copy it deliberately, rotate by deleting the state dir and reinstalling).

## Licensing notes

- ps-sshd source: your choice for this vendor tree (no header applied yet).
- Links **libssh 0.12.2** and **OpenSSL 3.5.x** statically (vcpkg
  `x64-windows-static`). libssh is LGPL-2.1: static linking requires that a
  user can relink the combination with a modified libssh — `fetch-deps.ps1` +
  the CMake configure line in this README are the documented recipe, and the
  source is available from the pinned vcpkg checkout. OpenSSL is Apache-2.0.
- Nothing here ships Microsoft or third-party binaries; everything is built
  from source on your machine.

## Known limits / out of scope

- SFTP server: INIT/REALPATH/STAT/LSTAT/FSTAT/OPENDIR/READDIR/OPEN/READ/
  WRITE/CLOSE/REMOVE/MKDIR/RMDIR/RENAME/SETSTAT/FSETSTAT plus EXTENDED
  (`posix-rename@openssh.com` for atomic overwrite, `readdir@openssh.com`;
  other extensions answer `OP_UNSUPPORTED`), every operation audited as
  `sftp_op` (with a mapped error string whenever the status is not
  OK/EOF). Policy: STAT follows reparse points, LSTAT does not;
  REMOVE/RMDIR/RENAME unlink the link itself and never touch the target
  behind a junction/symlink; SETSTAT maps the permission word to the
  READONLY attribute and accepts-and-ignores size/uid/gid/times; rmdir of
  a non-empty directory answers SSH_FX_FAILURE (libssh 0.11 has no
  SSH_FX_DIR_NOT_EMPTY, so this matches the vendor default arm). Path
  rules: bare relative paths resolve against the session home directory
  (the state dir in production) — the shape OpenSSH `scp` sends for a
  bare destination (`host:file`), proven with both `scp` and `sftp`;
  absolute `X:\...` paths and the `/C:/...` client shim work too; `..`
  traverses clamped at the drive root (no chroot); UNC and drive-relative
  paths are rejected. The sftp subsystem reports exit status 0 when a
  channel ends cleanly, so OpenSSH `scp`'s exit code reflects the transfer
  (it used to exit 1 even on success — QW-29). The legacy SCP protocol is
  not offered: OpenSSH `scp`/`sftp` clients work in SFTP
  mode (`scp -O` does not — no `scp` subsystem). No agent forwarding, no
  X11.
- One connection can carry many channels (exec channels multiplex next to a
  long-lived shell session); overall channel limits are libssh defaults.
- The `ONSTART` task means the server is up from boot; for on-demand use run
  `ps-sshd serve` manually (that is what the e2e phase A does).
- PowerShell is launched per exec; very high exec rates will pay process-spawn
  cost. The persistent `shell` path avoids that for interactive use.
- The shell channel translates clients that wrap commands in cmd.exe-style
  sentinels (`echo TAG%errorlevel%`) into their PowerShell equivalent, so
  tools like control-mcp get working completion markers; other clients see a
  plain interactive PowerShell.
- Failed PowerShell commands would otherwise reach clients as CLIXML with
  `_xHHHH_` escapes; stderr is flattened to plain text before it leaves the
  box. Scope: exec stderr is demangled whole-buffer after the fact; shell
  stderr goes through a stateful streaming decoder that is safe across read
  chunk boundaries (a `_xHHHH_` split over two chunks still decodes). UTF-16
  surrogate pairs (`_xD83D__xDE00_` form — each escape with its own trailing
  underscore, as PS 5.1's `Export-Clixml` emits) join into one code point;
  unpaired highs/lows are dropped.
- No connection rate limiting and no pre-authentication handshake timeout: a
  TCP connection that never completes auth is held by libssh defaults. The
  threat model is a LAN/VPN where the port is only reachable by trusted
  clients; an internet-exposed deployment would need fronting protection.
- F19 (known leniency): base64 decoding skips padding/newlines/spaces and
  silently drops a trailing partial 6-bit group instead of rejecting
  non-canonical input. Malformed key material degrades to "never matches"
  rather than an error; the comparison path stays safe either way.
- F20 (idle reclaim): a connection with no open channels is held for the idle
  grace (default 60 s; `PS_SSHD_IDLE_GRACE_MS` overrides) so multiplexed
  clients can open the next channel, then reclaimed and audited
  `conn_closed_idle`; client-side disconnects audit `conn_closed_client`.
  Until reclaimed, an idle connection holds its thread for at most the grace
  window.
- `status`'s listening-owner lookup is IPv4-only (`GetExtendedTcpTable`); a
  listener on an IPv6-only socket would show as "port listening, owner
  unknown". IPv6 owner resolution is backlog.
- Children run in a job object with KILL_ON_JOB_CLOSE: ps-sshd dying never
  orphans powershell processes (which previously could hold inherited
  listener sockets open and pose as a zombie listener on the port).
- Known limit: if powershell exits on its own while a grandchild it spawned
  still holds the inherited output pipe, and the SSH channel stays open, the
  output pump keeps waiting for pipe EOF until the channel closes (channel
  close kills the per-session job, which frees the pipe). Unblocking earlier
  would need cross-thread handle-pump coordination; revisit only if a client
  integration actually hits it.
- Exit codes are flattened for clients: every command runs inside one
  `powershell -NoProfile -NonInteractive -EncodedCommand` wrapper
  (`run_powershell_exec`), and any non-zero inner exit — a plain native
  command's, or a nested powershell's own — resurfaces on the SSH channel as
  exit status 1, whatever the inner code was (measured: inner `exit 2` →
  channel 1; `cmd /c exit 3` → channel 1). Clients that need exact exit codes
  must encode them in-band (control-mcp's `file_find` search guarded failures ride
  on stderr markers for this reason). Propagating `$LASTEXITCODE` through the
  wrapper was measured to work but would flip the "native command failed,
  script continued successfully" case from 1 → 0 — a failure-detection
  regression — so it stays backlog (control-mcp F-T13-1), not applied.