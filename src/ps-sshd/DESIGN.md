# ps-sshd — design

A Windows counterpart to the SSH side of `control-mcp`: a single self-installing
executable that runs under Task Scheduler as **SYSTEM**, listens for **encrypted,
public-key-authorized** SSH connections, and hands each session's commands to
**PowerShell** — the same way control-mcp's SSH transport talks to Linux boxes
today, but on Windows.

## Why this shape

- **Real SSH, vendored library, no hand-rolled crypto.** The SSH transport, key
  exchange, and public-key auth come from **libssh** (LGPL-2.1) with **OpenSSL**
  as its crypto backend, built statically by vcpkg (`vendor/`, gitignored,
  reproducible via `fetch-deps.ps1`). Nothing in this project implements
  crypto or packet framing. Static linking under LGPL-2.1 §6 is satisfied by
  shipping the exact build recipe (`fetch-deps.ps1` + `CMakeLists.txt` +
  sources); see README "Licenses".
- **One exe, four face-offs of the same binary.** Task Scheduler must launch a
  plain executable path; the installer must run from double-click or shell with
  elevation. Command-line mode keeps both honest and testable:
  - `ps-sshd install` / `uninstall` — operator-facing, self-elevating.
  - `ps-sshd serve` — the face Task Scheduler runs (also runnable by hand for
    tests, as any user).
  - `ps-sshd keygen` / `status` / `fingerprint` — operator helpers.
- **SYSTEM is the point.** control-mcp drives LAN hosts as whatever the remote
  sshd runs as; on Windows the equivalent of today's root-ish Linux sessions is
  running as `NT AUTHORITY\SYSTEM`, which only a service context can do. The
  The Task Scheduler entry is created from an XML definition carrying the principal
  (SYSTEM `S-1-5-18`, `HighestAvailable`) and a boot trigger — `schtasks` runs
  **without** `/RU` or `/RL`, because the XML form supplies both; `/Run` follows so the
  port is live without a reboot.
- **Authorized = key in `authorized_keys`, full stop.** Password auth is
  compiled-in-denied (the callback refuses unconditionally) so a stray config
  can never widen the door. The key file lives in `%ProgramData%\ps-sshd`,
  ACL-restricted to Administrators+SYSTEM at install time.

## Components

```
ps-sshd.exe
├── main.cpp        mode dispatch, exit codes, console output
├── util.*          base64/UTF-8/UTF-16 codecs, path helpers, elevation
│                   check, ACL hardening, key material, port probes
├── config.*        CLI parse + defaults (port, bind, state dir, task name)
├── authz.*         authorized_keys parse + presented-key comparison
├── sftp_path.*     pure SFTP frame scan + path resolution (no FS, no sockets)
├── server.*        libssh listener, accept loop, auth, session bridge,
│                   multiplexed SFTP pump
├── bridge.*        powershell.exe spawn + stdout/stderr pump + exit status
│                   + PS 5.1 stderr decoder (whole-buffer and streaming)
├── install.*       install/uninstall/upgrade: copy, host key, task, verify, dialogs
└── audit.*         JSONL audit log (connection, auth attempt + key
                    fingerprint, exec command, session finish + exit code)
```

`keygc` is the maintenance counterpart of `keygen`: it triages `~/.ssh`
keypairs against the state `authorized_keys` (dry-run KEEP/DELETE verdicts;
`--apply` deletes orphans and prunes stale `ps-sshd@` lines, `.bak` first).

`upgrade` swaps the deployed binary only (stop task → wait for image-handle
release → copy exe → restart → verify deployed SHA-256 == source); it never
touches keys, trust state, firewall, or the task definition — updates go
through `upgrade`, not re-`install`.

### Session lifecycle (`serve`)

1. `ssh_bind_listen` on the configured port (default **2222**, deliberately
   not 22 so a real OpenSSH server can coexist).
2. Accept loop; **one thread per connection** (libssh thread callbacks set via
   `ssh_threads_get_default()` before `ssh_init()`).
3. Per connection: `ssh_set_server_callbacks` →
   - `auth_pubkey_function`: two-stage public-key flow, because OpenSSH clients
     probe before signing. A *probe* presentation (state NONE) of an authorized
     key answers `SSH_AUTH_SUCCESS` — libssh turns that into PK_OK, "this key is
     acceptable, proceed to sign" — while an unauthorized probe is refused and
     audited (`auth_probe_rejected`). Refusing probes outright would break
     clients that probe before signing. The *signing* presentation (state
     VALID) is accepted only when the key is authorized and the signature
     verifies; failures are audited (`auth_key_unknown`).
     `auth_password_function`: deny. `auth_none_function`: deny.
   - `channel_open_request_session_function`: create the channel with
     exec/shell/pty callbacks.
4. Exec request: `powershell.exe -NoProfile -NonInteractive -ExecutionPolicy
   Bypass -EncodedCommand <base64(UTF-16LE(command))>`. This path is
   deliberately *buffered*, not streamed: stdout/stderr are drained concurrently
   into memory while the command runs, and only on completion (or the
   `--exec-timeout` deadline, default 120 s) is the batch sent to the channel,
   followed by the real exit code via `ssh_channel_send_exit_status` and channel
   close. A timeout kills the process and says so (`exit 124` + a stderr
   notice), never a silent success. Buffering keeps exec a bounded
   request/response with exact exit-status semantics; streaming is the shell
   path below. stderr passes through the whole-buffer CLIXML/`_xHHHH_`
   demangler before it leaves the box.
5. Shell request: same binary without `-EncodedCommand`, stdin/stdout/stderr
   all piped and *streamed* as they arrive; channel EOF closes stdin. stderr
   goes through a stateful decoder (`ShellStderrDecoder`) that flattens PS
   5.1's CLIXML/`_xHHHH_` error format across chunk boundaries: a `_xHHHH_`
   split across two read chunks still decodes, and incomplete tails are held
   back rather than emitted garbled. Surrogate pairs (`_xD83D__xDE00_`) join
   into one code point; unpaired surrogates are dropped. PTY requests are
   accepted (return 0) but powershell runs in line mode; documented, not
   faked as a terminal.
6. Every accepted connection and every exec writes one JSONL audit record.

### Connection lifetime, multiplexing, keepalives

- One connection carries many channels at once (exec, shell, SFTP). The event
  thread owns `dopoll`; nothing blocks the session on channel I/O.
- **Idle reclaim**: a connection with no open channels lives `idle_grace_ms`
  (default **60 s**; `PS_SSHD_IDLE_GRACE_MS` overrides so reclaim is provable
  in seconds). Any new channel revives it; expiry closes it and audits
  `conn_closed_idle`, socket loss audits `conn_closed_client`. This lets
  ssh2-style pools keep one connection per host while bounding how long an
  idle connection holds its thread.
- **Keepalives**: with no `global_request_function` registered, libssh answers
  `keepalive@openssh.com` with `REQUEST_SUCCESS` itself
  (`messages.c:1898-1916`) — exactly what ssh2's keepalive accounting
  consumes (four unanswered pings would otherwise tear the connection down).
  No server code; proven empirically (battery: 8 pings → 8 successes).
- **SFTP**: a `sftp` subsystem request runs `sftp_server_new`; the channel
  data callback feeds complete SFTP frames to the server (partial frames stay
  queued), and the connection loop drains them with
  `sftp_get_client_message` between dopoll rounds — one thread ever touches
  the session. Path resolution is pure and unit-tested (`sftp_path.*`,
  including the `/C:/...` drive shim OpenSSH clients emit). Relative
  requests (no drive, no UNC, no leading '/') resolve against the session
  home directory — the shape OpenSSH's `scp` sends for a bare destination
  (`host:file`) — with `..` traversal clamped at the drive root and no
  chroot (full-filesystem policy). Implemented over
  the real file system: INIT, REALPATH, STAT/LSTAT, FSTAT, OPENDIR/READDIR
  (dir handles close through the same CLOSE as files), OPEN/READ/WRITE/
  CLOSE, REMOVE, MKDIR, RMDIR, RENAME, SETSTAT/FSETSTAT, and EXTENDED
  (`posix-rename@openssh.com` for atomic overwrite, `readdir@openssh.com`;
  anything else gets OP_UNSUPPORTED). Reparse policy: STAT follows junctions
  and symlinks and reports the target; LSTAT reports the link itself;
  REMOVE/RMDIR/RENAME unlink or move the link only, never what sits behind
  it — a dangling junction still answers NO_SUCH_FILE on STAT and is removed
  link-only on REMOVE. SETSTAT policy: the permission word toggles
  FILE_ATTRIBUTE_READONLY (any write bit clear → read-only); size/uid/gid/
  atime/mtime are accepted and ignored (Windows has no equivalents); the
  Win32→fx error table maps 80/183 → FILE_ALREADY_EXISTS, 145 → FAILURE
  (libssh 0.11 has no SSH_FX_DIR_NOT_EMPTY — vendor default arm), 2/3 →
  NO_SUCH_FILE, 5 → PERMISSION_DENIED, 123/206 → BAD_MESSAGE. Every
  operation is audited as `sftp_op`.
- **Diagnostics**: `PS_SSHD_SSH_LOG=<level>` raises libssh logging to stderr
  (1 warning, 2 protocol, 3 packets, 4 functions; level 3 also captures the
  keepalive/global-request debug lines). Per-session verbosity is set to
  match, because packet-path logging consults the session, not the global
  level. Off by default.

### Session lifetime (job objects)

Every child process — exec and shell alike — runs inside its own Windows job
object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`:

- **exec** (`run_powershell_exec`): a per-command job; the handle is closed
  after the process exits, times out, or is aborted — *before* the drain
  threads are joined. Closing it kills any grandchild that outlived
  powershell and still holds a pipe write end; otherwise the drain `ReadFile`s
  never see EOF and the joins hang (the F6 failure mode).
- **shell** (`PowerShellShell`): a per-session job; `kill()` closes the job
  handle first, then terminates the child and joins the two pump threads. The
  reap path (channel close) and the shell worker can both reach `kill()`; a
  mutex serializes them so the double call is safe (handles are nulled under
  the lock). Session-lifetime semantics: the tree lives exactly as long as the
  SSH channel — nothing outlives it.
- `cmd_serve` itself runs inside a serve-level job, and per-session jobs are
  assigned *nested* inside it (permitted on Windows 8+): killing the service
  cascades to every session tree in one step.

Deferred, documented wrinkle: a shell child that exits *naturally* while a
grandchild still holds the inherited stdout pipe. The `exited` flag is driven
by pump EOF, so with a pipe holder present the worker's wait — like the pump's
`ReadFile` — only ends when the channel closes and the reap path kills the
job. Bounding that earlier would mean watching the process handle independently
of pump EOF (or overlapped I/O + `CancelSynchronousIo`); deliberately deferred
until a client integration actually hits it (see README "Known limits").

### Install flow (`install`)

1. Elevation check (`IsUserAnAdmin`); if missing, relaunch self with
   `ShellExecuteW(runas)` and exit — the UAC prompt is the installer.
2. Self-copy to `C:\Program Files\ps-sshd\` (`--program-dir` overrides for
   isolated installs), never overwrite a running binary in place (copy via
   temp + move). There is deliberately **no fallback location**: a SYSTEM
   executable must live where standard users cannot write, so a failed copy
   fails the install rather than degrading to a user-writable directory.
3. State dir `%ProgramData%\ps-sshd\` (`--state-dir` overrides):
   `host_ed25519.pem` (generated once with OpenSSL EVP, never silently
   rotated), `authorized_keys` (the service's trust set — install appends the
   client key's public half here and in the user's `~/.ssh/authorized_keys`),
   `audit.log` (created on first write).
4. ACL: state dir and key files restricted to SYSTEM + Administrators.
5. Task: created from a task XML file (written to %TEMP%, UTF-16LE+BOM, the
   shape `schtasks /Create /XML` expects) via `schtasks /Create /F /TN
   <task-name> /XML <file>` (`--task-name` overrides the default `ps-sshd`).
   The XML carries the principal (SYSTEM `S-1-5-18`, HighestAvailable) and the
   settings the bare-flag form would silently inherit wrong: BootTrigger,
   ExecutionTimeLimit PT0S (no 72 h kill), battery start/stop allowed,
   StartWhenAvailable, RestartOnFailure (1 min x 999). A firewall rule named
   after the task follows, then `/Run` so it is live immediately. The state
   dir is passed explicitly as a task argument so an isolated install can
   never silently fall back onto the production state.
6. Verify: TCP-probe the port up to ~8 s (40 probes x 200 ms backoff, the `install.cpp` wait loop); report fingerprint + pairing one-liner
   (`ps-sshd keygen`, or paste any ed25519/rsa pubkey) in a MessageBox and on the
   console. Failures say exactly which step failed and what to clean up.

### Uninstall

Stops + deletes the scheduled task and removes the firewall rule (both by task
name, so `--task-name` uninstalls an isolated install), then either leaves
state (default) or `--purge`s the state dir **and** the program dir. Purge
deletes permanently — no Recycle Bin (these directories hold key material;
`FOF_ALLOWUNDO` was dropped deliberately). Never touches `authorized_keys`
without `--purge`.

## Failure modes considered

| Situation | Behaviour |
|---|---|
| port already taken | `serve` exits nonzero with the bind error text; `status` shows the listening owner's PID + exe path separately — never conflated |
| host key missing/corrupt at serve | regenerate is *not* automatic (silent key rotation breaks trust); exit with a clear "run install again" hint |
| client presents an unauthorized probe | refused, audited as `auth_probe_rejected` (an *authorized* probe gets PK_OK — see session lifecycle) |
| powershell missing/blocked | exec returns exit 127 + stderr text; audited |
| command hangs | `--exec-timeout` (default 120 s) kills the child, reports `exit 124 + notice` |
| task runs but port unreachable | `status` shows task state vs listen probe separately — never conflated |
| task already registered | `schtasks /Create /F` overwrites the definition; the firewall rule is deleted before re-adding so repeated installs never accumulate rules |

## Testing plan

- **unit** (`tests/test_main.cpp`, plain-assert harness, no framework): base64,
  UTF-16 `-EncodedCommand` blobs, SSH wire-blob shapes, authorized_keys parsing
  (options, comments, junk lines), config defaults/overrides, audit line shape,
  key material round-trips, shell-line sentinel translation, the PS stderr
  decoder (whole-buffer + split-across-chunk streaming cases), and the SFTP
  frame scan + path resolver, and SFTP audit error-string composition.
  392 static `CHECK`/`CHECK_EQ` call sites (217 `CHECK` + 175 `CHECK_EQ`, comments
  stripped). The runtime check count is not measured on this box — no C++ toolchain.
- **regression** (`tests/bridge_shell_test.cpp`): the persistent-shell path
  without SSH. Variant `hang` is the F6/F7 regression: a grandchild holds the
  stdout pipe for 60 s; `kill()` must complete fast and leave no surviving
  process — including the shell's own powershell — and the test nests itself in
  a serve-level job so per-session job nesting is exercised as in production.
- **live e2e** (`tests/e2e-live.ps1`, non-destructive): everything runs under
  isolated names — task `ps-sshd-e2e`, port 2224, state
  `C:\ProgramData\ps-sshd-e2e`, program dir and client keys under `%TEMP%` —
  and the script refuses to run while production artifacts exist
  (`C:\ProgramData\ps-sshd` or port 2222 busy) unless
  `-AllowProductionOverride` is given. Phase A serves as the current user
  (keygen, exec, exit codes, identity, key rejection, password rejection,
  shell session, audit); phase B installs for real as a SYSTEM task and
  verifies principal/owner/`whoami`; cleanup runs `uninstall --purge` and
  verifies task, state, program dir, and firewall rule are gone. Needs
  elevation (the install/uninstall phases) and prints `E2E PASSED`.
- control-mcp integration note: its `transports/ssh.ts` talks plain SSH; any
  host entry pointing at this box works unchanged (documented, not wired here).

## Out of scope (deliberate)

the legacy SCP protocol (SFTP-mode `scp`/`sftp` clients are the supported
path), agent forwarding, X11, GSSAPI, keyboard-interactive, host-based
auth, per-user jails (the service is one privileged identity by design — that is
the Windows analogue of today's linux sshd root sessions, and the audit log is
the compensating control).