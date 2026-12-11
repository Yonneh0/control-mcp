# control-mcp

A single Model Context Protocol (MCP) server for full remote control and
monitoring of machines on a LAN: SSH (command execution, persistent shell
sessions, SFTP), scripted RDP on Windows, `adb` for Android devices,
Wake-on-LAN, local network probing, and system-event monitoring. One config
file declares the hosts; **every tool answers honestly about what a host can
actually do** — a box that cannot be reached or driven says so with the evidence
it measured, never a fabricated success.

Honest, machine-checkable reporting is the whole product. If a capability is not
configured, not possible, or was not observed, the result says so — and every
tool-level refusal carries an actionable recovery hint so the calling agent can
self-correct.

## Honesty model

Every tool result has a human summary and a machine-readable half:

- **success** — a one-line summary in `content[0].text` plus `structuredContent`
  with the measured fields (exit code, byte counts, verdicts, handles, timings).
- **refusal** — `isError: true`, `content[0].text` as `[CODE] message` followed by
  a second line `→ <hint>`, and `structuredContent: { code, message, detail, hint }`.

The recovery hint rides on the text line, so even single-block clients see it. A
call site supplies a specific hint when it can; otherwise the per-code table in
`src/hints.ts` fills one in, so **no tool-level error ships without a next step**.

Scope of that guarantee, measured against the SDK rather than assumed: it covers
every refusal built by `toolError` - 100% of in-process error paths. A schema
violation never reaches `toolError`: the MCP SDK parses `inputSchema` before the
tool callback (`validateToolInput`, @modelcontextprotocol/sdk 1.32.2,
`dist/esm/server/mcp.js:216-235`), and a failed parse throws
`McpError(InvalidParams)`, surfacing as JSON-RPC error -32602 carrying the zod
message. That is outside the hint guarantee by design: exact per-tool schemas are
kept so agents learn how to call each tool, rather than degrading every listing
to a permissive object to hint at arguments that were already invalid. Tools
registered without an `inputSchema` skip SDK validation entirely
(`mcp.js:221-223`).

**Non-printables never reach the model raw** (`src/sanitize.ts`). Remote bytes
can carry control codes that move the cursor or rewrite earlier output, bidi
overrides that reorder text, and zero-width characters that hide it, so every
tool result - the text block AND every string inside `structuredContent` -
passes through one sanitizer: TAB/LF are kept; CRLF pairs are normalised to LF
and disclosed as `N×CRLF→LF` (Windows hosts emit CRLF through every channel —
escaping every one would bury signal in noise — while a LONE CR, the actual
overwrite vector, is escaped); every other C0/C1/DEL, format character
(zero-width space/joiner/non-joiner, word joiner, bidi controls, BOM/ZWNBSP),
lone surrogate, unassigned codepoint (`\p{Cn}` — no agreed rendering exists for one),
U+2028/U+2029, and U+FFFD become visible ASCII escapes. When anything was escaped or
normalised, `structuredContent` also carries a `sanitized` marker with the counts
(derived from the text block OR from `structuredContent`). A
bounded summary is appended (`[2 non-printables escaped: 2×ESC; 3×CRLF→LF]`) so
an alteration is never silent. U+FFFD is labeled *undecodable bytes*, never
passed off as content. Legitimate text passes through untouched -
classification is by Unicode category, not code-unit range, so café, 日本語 and
🌍 are never rewritten. The sanitized view is **one-way by design**: an agent
that copies escaped text back through `file_write`/`file_patch` writes literal
backslash sequences, not the original bytes - a corrupted-but-visible write
beats an invisible reordering - and `file_patch` fails to *match* (and
therefore refuses) when an `oldString` carries escapes that are not literally
in the file. For byte-exact work use `file_transfer` download/upload, which
stream and never decode; `adb_files` pull/push are byte-exact the same way.

| code | when it is raised |
|------|-------------------|
| `AUTH_FAILED` | the host answered and rejected the credential (or the configured private key file is missing) |
| `HOST_UNREACHABLE` | nothing answered: timeout / refused / unreachable at connect time |
| `CAPABILITY_UNAVAILABLE` | not configured or not possible for that target (no config at all, RDP not declared, adb not installed, no system log source) |
| `TRANSPORT_SEVERED_RISK` | the safety gate refused a command that would stop the service carrying the live transport |
| `TIMEOUT` | the operation outlived its timeout (adb path; `exec` reports a timeout inside its result instead) |
| `SESSION_GONE` | a shell session id is unknown, closed, or died with its connection |
| `BAD_ARGS` | rejected before any remote action ran (paths, ranges, missing `confirm`, unwatched hosts) |
| `REMOTE_ERROR` | the request reached the target and failed there (SFTP, a screencap without its IEND chunk, `PostMessageW` refused, log query) |
| `INTERNAL` | unexpected failure in control-mcp itself; the message names the tool and carries its `message` — no stack trace is captured or written to stderr |

Nothing is asserted that was not observed:

- `exec` labels a killed command `timed out (TERM requested; the remote process may
  still be running)`, reports `exit code not reported` when the server sent no exit
  status, and reports a signal **only** when the server confirmed one.
- Windows `exec` through ps-sshd reports exit code **1 for every failure**: the
  server runs each command inside its own `powershell -EncodedCommand` wrapper, and
  any non-zero inner exit resurfaces as 1 regardless of the inner code (measured:
  `cmd /c exit 3` → 1; a nested powershell exiting 2 → outer 1). Exact values are
  NOT preserved. `file_find` search's guarded failures (invalid regex, missing root) are
  detected by their stderr markers, not by the exit code. Propagating
  `$LASTEXITCODE` through the wrapper was measured to work but would flip the
  "native command failed, script continued successfully" case from 1 → 0 — a
  failure-detection regression — so it stays backlog **F-T13-1**, not applied.
- `admin_exec` states the effective privilege it actually measured (see below); an
  inconclusive probe says `not measured`, never a guess.
- `PostMessageW` returning `FALSE` is raised as `REMOTE_ERROR` rather than reported
  as a click that landed.
- A missing or invalid config does not crash the server: it starts without a
  config seed, logs the offending path to stderr, and the sticky host store
  (`hosts.json`) keeps every host already referenced or remembered working. Only
  hosts that exist *nowhere else* are unknown, and referencing
  `user@address` on any host tool registers one on the spot. The local tool
   (`net`), the adb tools, and `power` (action "wake" — a
   MAC alone needs no host record) keep working with no config at all.

## Tools (23)

*Count = the registered tool surface: `p.define` + `p.noArgs` + `p.registerActionTool` calls in `src/tools/registry.ts`. Update it after any tool is added or removed.*

**Host discovery**
- `host_registry` — the sticky host store's operations (actions `list` /
  `remember` / `forget`), without touching config.toml or restarting the server.
  `list` returns the registry (name, addresses, os, observed identity facts, ssh
  user/credential refs, provenance, last seen); never any secrets. `remember`
  registers or updates an entry. New entries default to **pinned** (kept until
  removed with `forget`); pass `pinned=false` to put one on the decay schedule,
  and `retentionDays` for a per-entry window. Updating an existing entry needs
  only its name (or alias/address) plus the fields that change — omitted fields
  are kept. Fields: address, name, aliases, os, ssh user/port/key-path/password-
  **env-name** (never the secret), observed hostname/LAN IP/MAC, pinned,
  retentionDays.
- `host_probe` — actions `status` / `metrics` / `overview`. `status` probes one
  named host over every configured interface: ping on each address, SSH
  handshake, TCP/3389, and (for a declared Windows RDP account) the live policy
  probe. Returns a per-interface verdict plus the RDP verdict with its reason. It
  also separates **host** reachability (ping/ARP) from **SSH-service**
  reachability across an explicit state (`ready`, `auth`, `listening`, `refused`,
  `filtered`, `down`, `error`): a host that pings but whose port is refused,
  filtered, `listening` (open and a daemon answered but the handshake hasn't
  completed) or `auth` (open but the credential rejected) is UP and only the SSH
  service is down or misconfigured — it says so and tells you *not* to wake it.
  The probe proves the TCP port opens before negotiating, so a service that is
  answering is never reported as down, and an unauthenticated port is never
  reported as ready. An RDP `prerequisites present` verdict means port + policy +
  credential are in place, not that a session is proven. Run it before any RDP
  tool, or whenever a box is unclear. `overview` is the registry-wide sweep (the
  retired standalone status tool, folded in as an action): cached identity facts
  (hostname, OS, LAN IP/MAC) for every known or recently seen machine, plus a
  fresh short TCP probe of each ssh port, an honest power implication, and
  days-since-last-contact. Read-only — probes are short TCP connects, never
  logins — and it takes NO host parameter; one named host is `status` with
  `host`, and the two actions are not interchangeable.

**System metrics** (one SSH exec → a normalized snapshot; sizes are DECIMAL MB/GB; a
field that can't be measured is `null` + a warning, never a guess)
- `host_probe` (action `metrics`) — hostname, uptime, load average (Linux only), CPU
  count, memory and swap, per-mount disk usage, and the top processes by memory — for
  any SSH host (Linux `/proc` + `df -P` + `ps`; Windows one `Get-CimInstance`).
  `loadAvg` is always `null` on Windows (no such measure) and Windows per-process
  CPU% is `null` (the cheap snapshot does not measure it).

**Commands**
- `exec` — one shell command over SSH; stdout/stderr/exit code/signal/truncation/
  timeout/duration, with a bounded output preview on the text line. Safety-gated.
- `admin_exec` — same connection, same gate, plus a measurement of the account's
  *effective* privilege (`whoami /groups` looking for the High mandatory label
  `S-1-16-12288` on Windows, `id -u` on Linux), reported in the result. There is
  **no** runas/UAC wrapper and elevation is not faked: an unprivileged account runs
  the command with the rights it has and access-denied comes back from the target.

**Shell sessions** (persistent, cwd/env kept)
- `shell` — one tool, four actions: `open` (returns the session id), `run`
  (sentinel-delimited and safety-gated like `exec`; a session with a command
  already in flight refuses a second one), `list` (id, host, open/closed, and
  whether one needs resynchronisation), `close`. A timed-out `run` KEEPS the
  session: the next `run` interrupts the stuck command and resynchronises
  (cwd/env preserved) — only a shell that refuses to be interrupted needs
  `close` then `open`.

**Files** (SFTP discovery and byte-exact transfer)
- `file_find` — three discovery actions. Every action takes its root as `path`
  (list requires it; glob defaults to `/` on Linux and `C:\` on Windows; search
  defaults to `.`). `list`: a remote directory over SFTP
  (name, size, type from the mode bits, mode, mtime), capped to 500 entries per
  call with the total reported; missing directories fail with `REMOTE_ERROR`.
  `glob`: files by NAME under a directory over SSH, newest-first, bounded by
  `maxResults`. The glob dialect differs by OS and is not interchangeable: GNU
  `find -path` on Linux (where `**` behaves like `*`, because `-path` matches the
  whole path and `*` spans `/`), PowerShell `-like` (`* ? [ ]`) on Windows —
  and `-like` compares case-insensitively by default, unlike `find -path`, so
  `*.LOG` also matches `file.log` on Windows. A
  capped answer says so, and says whether more matches may exist (Windows caps in
  the remote query; Linux counts what arrived, unless the transport's 2 MiB output
  ceiling truncated it).
  `search`: content matches as `path:line:text` over SSH, capped by
  `maxResults`. Same caveat, louder: the
  regex dialect is POSIX ERE (`grep -E`) on Linux and .NET (`Select-String`) on
  Windows. `grep`'s exit 1 means "no matches", so it is reported as
  success-with-no-results, never as a failure; binary files are skipped.
- `file_transfer` — byte-exact movement over SFTP; streams never decode.
  `upload`: an absolute local path to a remote path — auth/network failures
  surface as `AUTH_FAILED`/`HOST_UNREACHABLE`, and a missing local source is
  caught locally instead of being reported as a remote failure. `download`: a
  remote path to an absolute local destination — a missing remote file fails as
  `REMOTE_ERROR`. An existing destination on either end is refused unless
  `overwrite: true`. Both report measured byte counts; both write files, so both
  require the call's intent description.

**File management** (over SSH/SFTP; the read/write family that `exec` can do
clumsily)
- `file_read` — a bounded window of numbered lines under a header giving the
  window and the real line count. A file larger than `maxBytes` is read truncated
  and the header says so; a NUL byte in the first 8 KiB is refused in favour of
  `file_transfer` download rather than shown as mojibake.
- `file_write` — write or append UTF-8 text and report the byte count. Refuses to
  clobber: an existing destination needs `overwrite: true` (and a directory target
  is refused), the same guard `file_transfer` upload applies.
- `file_patch` — targeted string edits, all validated against a working copy
  before anything is written: an `oldString` that matches 0 or several times
  refuses the **whole** patch, so no edit ever lands half-applied. A file it
  cannot read whole (>8 MiB) is refused rather than rewritten from a truncated
  read, and the result states that read-modify-write is not atomic — a concurrent
  editor's work can be lost.

**Local networking** (no host config needed)
- `net` — local network operations in one action enum: `probe` (reachability in
  both dialects: `mode: "ping"` (default) requires an actual reply line, because
  `ping.exe` exits 0 for unresolvable targets too; `mode: "tcp"` reports whether
  something listens on `address:port` — port is required there, its absence a
  BAD_ARGS refusal named after the tcp action; timeout/error strings explain
  refusals rather than silently reporting a host down), `arp` (this machine's
  ARP cache, for cross-checking MACs before waking), and `cdp` (a raw-socket CDP
  listener on one adapter). The two discovery actions keep their honest emptiness
  — an empty ARP table means the arp command yielded nothing parseable, zero
  neighbours means none were observed — and a CDP listener that cannot start (raw
  sockets typically need an elevated control-mcp process) answers
  `CAPABILITY_UNAVAILABLE` as a LOCAL failure of this machine, never an empty
  scan and never a verdict about a target.

**RDP** (Windows)
- `rdp_connect` (`connect` / `disconnect` / `status`) — creates the in-process
  MsRdpEx control and reports exactly what it achieved. On the acceptance box even control *creation* fails (a measured HRESULT), so `connected=false` and there is no window to drive; it never fakes a session — see *RDP* below.
- `rdp_input` — drives an **already-open** RDP window, one action per input kind:
  `screenshot` (`PrintWindow` of the window to an absolute PNG path, refusing an
  existing destination unless `overwrite:true`), `click` / `key` / `type`
  (window messages — `WM_*` and `WM_CHAR` — posted to that window; click
  coordinates are client-area relative). These act on a session that already
  exists (e.g. one opened with `mstsc`); they do not create one, and this
  server cannot open a scripted RDP session end-to-end (see *RDP* below).

Which window: the handle `rdp_connect` recorded for that host, otherwise a
machine-wide class lookup for the RDP host window class — used only when exactly
one such window exists. With several windows and none recorded for the host, the
actions refuse rather than guess which session to drive.

**System events**
- `monitor` (`start` / `stop` / `list` / `events`) — poll and
  drain; see *Monitor* below.

**Android** (`adb`) — these mirror the browser-control model (*snapshot → find →
click-by-target → verify*) so the same muscle memory drives a real device, and
every screen action targets parsed `uiautomator` nodes rather than guessed
pixels. The 25 single-action tools consolidated into 7 action tools sharing one
schema shape: `{ description?, args: { action, ... } }`, where `description` is
the operator-facing intent line — optional in the schema, **required for the
state-changing actions** (`adb_device root`, `adb_device settings`,
`adb_files push`): a call without it is refused before anything runs. Every
action keeps its former parameters, description substance, and result shape.
- `adb_device` — device state, inventory, and control: `status` (is `adb`
  there, which version, which devices — honestly `available: false` when the
  CLI is not installed), `state` (a compact health snapshot: battery
  level/status/plugged/temperature, wakefulness + screen/doze state, airplane
  mode, brightness, free space on `/data` — each section read independently,
  and one the dump cannot yield is `null` and listed as unavailable, never
  guessed), `current_app` (foreground package/activity), `root` (a device
  refusing root is reported, not hidden), `apps` (all | system | third_party),
  `open_app` (launch by package), `open_url` (http(s) only; `browserPackage`
  pins the handler so a rogue MIME registration cannot hijack the link),
  `settings` (get/put `system|secure|global`; a put **reads the value back**
  and reports whether it matched the write), `key` (named keys
  `home`/`back`/`recents`/`media_*`/`dpad_*` or a numeric code), and `preset`
  (`home`, `back`, `recents`, `notification_shade`, `quick_settings`,
  `collapse_shade`, `camera_rear`, `camera_front` — the last opens the camera
  and performs the selector flip, then re-reads the hierarchy to **confirm** it
  landed rather than assuming it did).
- `adb_input` — `tap`, `swipe`, `type` (`[A-Za-z0-9 ._-]`, spaces as `%s`).
- `adb_ui` — `dump` (structured element tree), `find` (by text / content-desc /
  resource-id / class), `tap` (tap a node **by selector**, self-correcting
  versus coordinate guessing), `set_text` (focus-by-selector + type; appends
  and cannot reliably clear — stated, not hidden).
- `adb_files` — `ls`, `pull`, `push` (streamed; the local file is verified
  after a pull).
- `adb_media` — device media + screen capture in one action enum: `play` /
  `pause` / `play-pause` / `next` / `previous` / `stop` / `rewind` /
  `fast-forward` / `volume_up` / `volume_down` / `mute` control the active
  session via `cmd media_session dispatch` with a keyevent fallback; `state`
  reads now-playing (best-effort). Screen capture and recording to absolute
  local paths: `screencap` (PNG signature **and** trailing IEND required;
  refuses an existing destination unless overwrite:true) | `screenrecord`
  (bounded silent clip, ≤180 s). Honest limits: `screenrecord` captures
  **no audio** on Android, and live video streaming needs a scrcpy bridge —
  neither is claimed.
- `adb_exec` — shell on the device, kept **standalone** rather than folded into
  another tool: a command-executing surface is the one surface that should not
  hide as a branch of a multi-action tool.

> The Windows-desktop browser-equivalent — a real UIAutomation element tree over
> RDP instead of blind `rdp_input` click x,y — is deliberate future work; the Android
> side is the complete model today.

**Windows host admin** (over SSH PowerShell; admin effect measured, state read back)
- `win`— Windows host admin in one action enum (16 actions, three members).
  security: firewall — `status_firewall` | `set_profile` (name + enabled) |
  `add_allow_rule` (inbound Allow for a port) | `remove_rule` (idempotent,
  verified); defender — `status_defender` (real-time / signature version /
  scan-overdue) | `realtime_set` (on/off, reads the boolean back) |
  `signature_update`. maintenance: update — `status_update` (pending count +
  top titles + `usoclient` availability via the Update COM API) and async
  `scan`/`download`/`install` via `usoclient`; the trigger result reports
  invocation, NOT verification (usoclient is asynchronous and its own exit
  code is unreliable), and progress is verified with `status_update`. No auto
  reboot. services — `status_service` (list, or one service, with
  Name/DisplayName/Status/StartType, `StartType` taken from
  `Win32_Service.StartMode`) | `start` / `stop` / `restart`. A service change
  resolves the target by **exact** name — never a wildcard, so `sshd*` cannot
  fan out to other services — refuses with "nothing was changed" if it does
  not match exactly one, then reads the state back and lets the **read-back**,
  not the exit code, decide whether it succeeded (restart reports the read-
  back status but claims no match). events — a bounded historical
  `Get-WinEvent` query (log + levels + count) over a base64 side-channel so
  a UTF-16 OEM event message survives; zero matching events and an undecodable
  payload are reported **differently**, never a silent "0 events" (distinct
  from the `monitor` tool, which reports only *new* events after a baseline).
  Every mutation reads the setting/rule (or service state) back, and the
  result states the effective privilege, so a standard-integrity token is
  reported, not shown as a silent success. It refuses stop/restart/start of
  the services that carry this very SSH path (`sshd`, `termservice`, `winrm`,
  …) — a control-path service is refused per service, not per verb. Scans
  are not started here (they outlive a tool timeout). Per-action timeout
  defaults are preserved exactly (update triggers 60000 ms; everything else
  30000 ms).
- PowerShell is invoked via `-EncodedCommand` so it works whatever the remote login
  shell is (Windows OpenSSH often defaults to `cmd.exe`).

**Power** (loud by design)
- `power` — one action enum for every loud operation plus its non-destructive
  companions. `shutdown` / `reboot` issue the command fire-and-forget
  (`shutdown /s /t 5` / `shutdown /r /t 5` on Windows, `systemctl poweroff` /
  `systemctl reboot` on Linux — the box stays off until reached on site or
  woken, or comes back up), while `cycle` runs a tracked cycle: issue the
  stop, watch the address go silent, send one magic packet (a known MAC is
  required when wake is asked for and none is stored), and watch for an
  answer with a timestamped timeline. Verdicts read *silent / answered*,
  never off/on — silence is equally consistent with powered off, asleep,
  wedged mid-shutdown, or off-network. `wake` sends the Wake-on-LAN magic
  packet for a bare MAC: a successful send is NOT evidence the frame reached
  the NIC or the machine woke; give it `address` and the server keeps a
  wake-watch (watching / awake +Ns / timeout) and refuses to re-send while
  one runs, otherwise it fans out to every IPv4 interface's directed
  broadcast plus `255.255.255.255`. `status` reads tracked cycles and
  wake-watches back — phase, measured timeline, probe counts, verdict —
  poll-based, never push: silence is reported as silence, never "off".
  `shutdown` / `reboot` / `cycle` require `confirm: "yes"` and refuse any
  host that is localhost/loopback or shares an address with the machine
  running control-mcp; `wake` and `status` need no confirmation. Re-issuing
  a cycle for a host with one in flight is refused — poll `status` instead.

**SSH keys**
- `key_rotate` — inspect or drive control-mcp managed SSH key rotation for one host:
  `status` (read-only lineage table, no connection is made), `rotate` (force a
  rotation now — ignores the 7-day age gate, injects the new public key remotely, and
  verifies with a real authentication attempt before any local commit), `purge`
  (remove retired keys past their retention window from the remote authorized_keys
  and the local lineage; the force variant is deliberately not exposed). Only
  control-mcp-managed keys are touched, and a skipped, partial, or failed rotation is
  reported as such — never as a completed one.

## Architecture

```
src/index.ts            stdio MCP server (stdout is JSON-RPC only; stderr is the log)
src/tools/registry.ts   the 41 tools + the audited pipeline: zod -> safety gate -> transport
src/config/             TOML config: schema (zod, .strict()), loader, secret resolution
src/transports/ssh.ts       ssh2 exec, persistent shell sessions (in-band sentinel), SFTP streaming
src/transports/fileops.ts   pure file-management builders/parsers (find+grep, PowerShell, patch) — no transport
src/transports/netprobe.ts  ping / TCP probe / ARP / Wake-on-LAN / CDP raw-frame listener / RDP policy probe
src/transports/monitor.ts   event monitors: Windows Event Log + journald polling, per-host queues
src/transports/winsnapshot.ts PrintWindow -> PNG (koffi FFI: user32 + gdi32, hand-built PNG)
src/transports/wininput.ts  window enumeration + keyboard/mouse via PostMessageW (koffi FFI: user32)
src/transports/msrdpex.ts   MsRdpEx COM bridge (koffi); see RDP below for its honest limits
src/transports/adb.ts       Android devices via adb argv spawns (never through cmd.exe)
src/safety.ts         self-sever guard: refuses commands that stop the transport carrying them
src/capability.ts     per-host RDP verdict with measured evidence and human-readable reasons
src/errors.ts         ControlError + the two result builders (text line and structuredContent)
src/hints.ts          the per-code recovery-hint table every refusal falls back to
```

Note: `src/ps-sshd/` is the Windows SSH server the Windows exec path targets — a
separate C++ project built and tested by its own toolchain (`fetch-deps.ps1` +
CMake), not by `pnpm build` or control-mcp's toolchain; control-mcp's suite only
runs against a prebuilt `ps-sshd.exe` when one is present.

`registerTools()` returns a dispose handle: the event-monitor polls stop before the
SSH transport closes, so teardown cannot resurrect connections. The same guarded
pipeline wraps every tool, so a thrown `ControlError` always becomes a coded result
and anything unexpected becomes `INTERNAL`.

## Transports

**SSH** — the primary path on every host. Authentication is `privateKeyPath`
(`~` and `%VAR%` expanded; a missing or unreadable key file is `AUTH_FAILED` before
connect) or a password, resolved from `passwordEnv` / the `CONTROL_MCP_PW_<HOST>`
env convention first and falling back to an inline `password`. Connections are
cached per `host|address|user` with keepalives and evicted by identity on
error/close, so a reconnect cannot be clobbered by a dead client's handler; a closed
connection marks that host's shell sessions gone. Output is capped at 2 MiB per
stream with `truncated: true`. On timeout the channel asks the server for TERM and
the channel is destroyed — whether the server honored it is only visible through
the exit/close signal field, so it is not asserted. Shell sessions are `term: dumb`,
120×40, and command completion is detected by an in-band sentinel line the shell
itself prints (`CTL_MCP_<session-id>_<seq>_END<exitcode>` — the sequence increments per
command, so two commands sharing a session cannot be confused); only a full sentinel
line resolves, the echoed wrapper is cut out, and the exit code is appended as
`[exit N]`. Transfers stream with `fastPut` / `fastGet`.

**RDP** — declared per host by `capabilities.rdp = true` or a full `[hosts.rdp]`
block (either counts, and the gate and the verdict agree). When declared,
`host_probe` (action `status`) measures the target instead of assuming: TCP/3389,
`LimitBlankPasswordUse`, NLA (`UserAuthentication`), and a live network-logon probe.
A stored Windows Credential Manager entry (`cmdkey`, target `TERMSRV/<address>`)
counts as a credential path, as do `credentialTarget` / `passwordEnv`.

`rdp_connect` creates the MsRdpEx control in-process. Whether it can actually reach
a live session (`Connected=1`) depends on the environment: MsRdpEx's Detours hooks
attach only inside real client processes, so a plain in-process host may be able to
create the control and its input window without ever establishing a session. When
that happens `rdp_connect` says so verbatim with the real last error, and `status`
keeps saying it. The `rdp_input` actions act
on whatever RDP window is open on the control machine (class `AxHostWindow`) — when a
control window exists its handle is recorded, but with no live session nothing reaches
a remote desktop, and `connected=false` is in the same result; when no window exists at
all those actions return `BAD_ARGS`. **A scripted RDP session driven end-to-end by this
server is not currently implemented:** the intended route is an MsRdpEx-enabled host
launched on the target itself, which is a TODO, not a shipped path. The screen-capture
surface for a *connected* session is not bound, because with no reachable connected
session it would be FFI that fails at first use.

**Measured on the acceptance box (2026-11).** `rdp_connect` there returned
`connected=false, attempted=true, lastError=DllGetClassObject(CLID
MsRdpClientNotSafeForScripting) -> 0x80040111` (REGDB_E_CLASSNOTREG). `node` and
`MsRdpEx.dll` are both x64 (not a bitness problem), and the *Microsoft* control's
CLSID is registered, but that MsRdpEx build does not serve the requested CLSID through
its exported `DllGetClassObject` (`MsRdpEx.MsRdpClientNotSafeForScripting` has no
ProgID). So control **creation**, not the session hook, is the first blocker here:
scripted RDP on that box needs a matching MsRdpEx registered for the runtime. This was
measured, not assumed — the tool reported the failure verbatim rather than faking a
session. `host_probe` still measures the target's real RDP policy over SSH
(listeners, `LimitBlankPasswordUse`, NLA, a live logon probe) independent of the local
MsRdpEx control, and reported an accurate "refused — blank password + NLA" verdict on
a second box. A `prerequisites present` verdict there means only that the target is
reachable on 3389 with an acceptable policy and a configured credential; it is **not**
proof this server can open a session — as above that path is not implemented, so
`host_probe` is a network/policy report, never a "RDP works" claim.

**ADB** — `adb` is invoked as argv arrays, never through `cmd.exe`. A missing binary
is `adb_device status → available: false` and `CAPABILITY_UNAVAILABLE` on the operations
that need it; screencaps that lack a PNG signature or the trailing IEND chunk are
rejected instead of written as unopenable files; a killed child keeps its partial
output and reports the signal. UI tools parse `uiautomator` XML into a node tree so
taps/fills target elements, not coordinates; file ops stream via `adb pull`/`push`
and verify the local file; a settings write reads the value back. Actions use
explicit components and system services (`uiautomator`, `media_session dispatch`,
`monkey` launcher) rather than MIME `VIEW` intents, because on a real device any
installed app can register a MIME type and silently hijack a generic `VIEW` (an
audio `VIEW` here was swallowed by Termux and played nothing) — a lesson baked into
the design.

**Screen capture and input on Windows** — `winsnapshot.ts` renders a window with
`PrintWindow` (trying `PW_RENDERFULLCONTENT` first, which DWM-composited windows
need, falling back to plain 0), reads it back with `GetDIBits`, and writes a PNG
built by hand. `wininput.ts` enumerates windows and posts `WM_KEYDOWN` / `WM_CHAR` /
`WM_*BUTTONDOWN` messages to a specific handle; `PostMessageW` returning `FALSE` —
minimized window, locked workstation, a window that ignores messages — is raised as
`REMOTE_ERROR`.

## Configuration

Config lives at `%APPDATA%\control-mcp\config.toml` (Windows) and can be overridden
with the `CONTROL_MCP_CONFIG_PATH` environment variable — an explicit path wins,
otherwise the per-user default. `src/index.ts` and the tools resolve the same path,
so the override applies to the running server and to the paths quoted in error
messages.

The config is a **seed, not the registry**. Hosts live in a sticky store at
`%APPDATA%\control-mcp\hosts.json` (override with `CONTROL_MCP_HOSTS_PATH`):
config entries are merged in at startup without clobbering runtime-observed
facts, and any host you simply *reference* (`host="user@address"` on any host
tool, or `host_registry`) is added automatically, tracked with last-seen/
reachability, and pruned after 30 days unseen — no config edit and no restart
required. Pinned entries (`host_registry`'s remember action defaults new entries to pinned) are
exempt from pruning; unpinned entries decay on the store-wide window
(`CONTROL_MCP_HOST_RETENTION_DAYS`, default 30) or their own `retentionDays`.
Missing or invalid config is no longer fatal: the server starts with
the store alone. Secret values are never stored, only references (key paths,
`passwordEnv` variable names).

A complete example (the addresses use the RFC 5737 documentation range
`192.0.2.0/24`; substitute your own):

```toml
# control-mcp config

[[hosts]]
name = "build-01"
address = "192.0.2.10"
os = "linux"                 # windows | linux

[hosts.ssh]
port = 22                     # optional: omitting it means "transport default at use
                              # time", so a seed never overwrites a port recorded at runtime
user = "deploy"
privateKeyPath = "~/.ssh/id_ed25519"

[[hosts]]
name = "workstation"
address = "192.0.2.11"
os = "windows"
# alternateAddresses = ["192.0.2.41"]   # optional: extra addresses, probed too; a live alternate is used, marked degraded

[hosts.ssh]
port = 22
user = "operator"
privateKeyPath = "~/.ssh/id_ed25519"

[hosts.rdp]                  # omit entirely for non-RDP hosts
port = 3389
user = "operator"
credentialTarget = "TERMSRV/192.0.2.11"   # a Windows Credential Manager entry
# passwordEnv = "CONTROL_MCP_PW_WORKSTATION"   # alternative credential source
# domain = "WORKGROUP"
# width = 1920                            # 640..7680
# height = 1080                           # 480..4320

[hosts.capabilities]
rdp = true

[[hosts]]
name = "kiosk"
address = "192.0.2.12"
os = "windows"

[hosts.ssh]
port = 22
user = "kioskuser"
privateKeyPath = "~/.ssh/id_ed25519"

# Optional. The key has a default, so [safety] may be omitted entirely.
[safety]
refuseSelfSevering = true     # consulted by the exec/shell safety gate
```

Rules the loader enforces:

- Every object schema is `.strict()`: an unknown key is a config error naming the
  offending key, and the file is skipped whole rather than half-applied. The server
  then starts **without that config seed** — the sticky store keeps every already-
  remembered host working (see *Hosts without config*), so a typo in `config.toml`
  does not delete machines.
- At least one `[[hosts]]` entry. Host names are uniquely resolvable; two hosts may
  not share a name, address, or alternate.
- Each `ssh` block needs `privateKeyPath`, `password`, or `passwordEnv`;
  `passwordEnv` must be `UPPER_SNAKE_CASE` (same rule in the `rdp` block).
- `defaultHost` must name a configured host. If it is absent and more than one host
  is configured, every host-scoped call must pass `host` explicitly — omitting it
  returns `BAD_ARGS` with the known-host list instead of picking one.
- The `host` argument accepts a name or any configured address (primary or
  alternate).
- Secrets: prefer env (`passwordEnv`, or the `CONTROL_MCP_PW_<HOST>` naming
  convention) or Windows Credential Manager. An inline `password` is supported and
  never appears in tool results or logs; `host_registry` reports only whether RDP is
  configured.

Environment variables control-mcp reads: `CONTROL_MCP_CONFIG_PATH` (config
location), `CONTROL_MCP_DISABLE_MAIN` (see *Build, typecheck, test*),
`CONTROL_MCP_HAS_CRED=1` (declare that a credential exists when it cannot be
resolved from config or `cmdkey`), plus the `CONTROL_MCP_PW_<HOST>` /
named-`passwordEnv` secret convention and `APPDATA`. Also read: `CONTROL_MCP_HOSTS_PATH`
(sticky-store location), `CONTROL_MCP_HOST_RETENTION_DAYS` (decay window),
`CONTROL_MCP_KEYS_DIR` (managed key directory), `CONTROL_MCP_ADB_PATH` (the `adb`
binary), and `PS_SSHD_STATE_DIR` (key-rotation state).

### Blank-password Windows accounts

An account with a blank password is **unreachable over the network by design**:
Windows' `LimitBlankPasswordUse` (the default) rejects blank-password network logon,
so RDP for that account cannot authenticate no matter how the transport is
configured, and NLA (`UserAuthentication=1`) then demands exactly the credential
policy forbids. control-mcp derives this from measurement, not assumption: when
`[hosts.rdp]` is declared for such a host, `host_probe` probes network logon and
reports the refusal with the evidence. When no `[hosts.rdp]` block is present it
short-circuits to `not-declared` first. Either verdict is correct and expected —
**not** a bug and **not** a transport problem: do not retry with a different
transport; set a password or change NLA from the console.

## Prerequisites

- Node **≥ 20.6** (`package.json` engines). This repo is ESM (`"type": "module"`,
  `module`/`moduleResolution`: `Node16`), so every relative import in `src/` carries
  a `.js` specifier — the source compiles to `build/` and runs as written.
- pnpm for installs; `pnpm-lock.yaml` is the source of truth.
- Runtime dependencies: `@modelcontextprotocol/sdk` (stdio server), `ssh2`
  (SSH/SFTP transport), `koffi` (FFI to `user32`, `gdi32`, `ole32`, MsRdpEx),
  `smol-toml` (config), `zod` (schemas).
- **RDP control** requires MsRdpEx installed on *the machine running control-mcp*
  (`DLL_PATH_DEFAULT` points at the default Devolutions install location). Without
  it `rdp_connect` reports the load failure and its HRESULT; the rest of the server
  is unaffected. The koffi target DLLs load on first use: importing these modules
  registers koffi struct type descriptors for the bridge (e.g. `msrdpex.ts`), but no
  target DLL is touched until a call needs one — that is what the lazy-FFI invariant
  protects.
- **adb is optional.** Absent, `adb_device status` answers `available: false` with the
  reason and the adb tools answer `CAPABILITY_UNAVAILABLE`; nothing else is affected.
- Local networking tools shell out to Windows built-ins (`ping.exe`, `arp.exe`,
  `cmdkey.exe`, `powershell`); `net` (cdp action) additionally needs an
  elevated control-mcp process for its raw socket.

## Build, typecheck, test

```bash
pnpm install                                              # pnpm-lock.yaml is authoritative

node node_modules/typescript/bin/tsc -p tsconfig.json     # build: src -> build/
node node_modules/typescript/bin/tsc --noEmit -p tsconfig.test.json   # typecheck: src + test
```

`package.json` scripts: `build`, `typecheck` (`tsc --noEmit -p tsconfig.test.json`),
`test` (runs the fast tier through `scripts/check-test-budget.mjs`, which fails the
run above a 1.4s budget — `VITEST_BUDGET_MS` overrides), `test:raw` (the bare
`cross-env CONTROL_MCP_DISABLE_MAIN=1 vitest --run`), and `test:integration`
(`vitest --run --config vitest.integration.config.ts`).

Two tiers, by design: the default suite is the sub-2s inner loop — no real
subprocesses, no real-clock waits (fake timers), no native FFI (koffi is
aliased to a stub that fails loudly if reached). Tests that earn their keep by
touching real things — real SSH servers, real keygen binaries, real spawned
shells, measured wall time — live in `test-integration/` and run under
`pnpm test:integration`. Nothing is dropped by the split: both tiers together
cover every case the single suite did.

Tests must disable the entry point, because importing `src/index.ts` would otherwise
call `main()` and open the stdio server:

```bash
CONTROL_MCP_DISABLE_MAIN=1 node node_modules/vitest/vitest.mjs --run test/
```

What the suites cover: config schema/loader behavior against the TOML fixtures, the
safety guard's refusal *and* over-refusal tables, capability verdicts, monitor
semantics (baseline, dedupe, queue, drain), the error/hint pairing, the secrets
resolver (path expansion, empty-vs-unset env vars, unreadable keys), `wininput`
VK/lparam mapping, and the SSH exec + shell sentinel protocol — the live-host
cases skip automatically when no host is configured, and the ps-sshd-backed
suites live in the integration tier.

A raw-stdio acceptance harness (`harness/`) drives the built server as an MCP client
and asserts a clean `initialize` handshake, tool-schema integrity, real tool results,
JSON-only stdout, and a clean exit on stdin EOF:

```bash
python harness/mcp_stdio_harness.py node build/index.js --call host_registry '{"args": {"action": "list"}}'
```

## Safety

`exec`, `admin_exec`, and `shell`'s `run` action pass every command through
`safety.checkCommand` before anything reaches a host. The guard refuses commands that
stop or reconfigure a transport-carrying service with `TRANSPORT_SEVERED_RISK`. On
Windows both pattern sets always apply — stopping `TermService` severs an RDP session
even when the command arrived over SSH, and stopping `sshd` kills the exec path —
because a stopped Automatic service does not self-heal and the box becomes
unreachable until someone touches it. Linux patterns apply on the SSH transport:
`systemctl stop|restart|disable|kill|mask sshd|ssh`, `service ssh stop|restart|kill`,
`pkill -x sshd`, `killall sshd`, plus the bare verbs (`systemctl stop|…|mask`, `pkill`,
`killall` with no unit named) — a bare transport verb after a transport-naming segment
is the same cut.

Behavior as measured against the guard:

- **refused**: `Stop-Service sshd`, `net stop TermService`,
  `sc config sshd start= disabled`, `Set-Service -Name sshd -StartupType Disabled`,
  `taskkill /im sshd.exe /f`, `systemctl restart ssh`, `pkill -x sshd`, and service
  verbs behind a command prefix — `cmd /c "net start sshd"`,
  `powershell -Command "net start sshd"` (the prefix is stripped, so the verb is back
  at the start of the segment).
- **allowed**: `findstr sshd f.cmd`, `journalctl -u sshd`, `systemctl reboot`,
  `systemctl stop sshd.socket` — the service verbs must be at a segment start and the
  unit tokens are bounded, so mentions and neighboring units pass.

Parsing is per segment (`;`, `&`, `|`, newlines) after normalization that strips
quotes and collapses whitespace, with verbs anchored to segment start. It fails safe
toward refusing.

Escape hatch: `override: "sever-transport"` runs a refused command anyway. That is
genuinely dangerous — it is how you cut your own branch off the tree. Use it only
when you already have another way back (console access, the other transport, a
scheduled rescue); otherwise pick a command that does not stop sshd/TermService.
Every use logs an `AUDIT control-mcp: <tool> on host=<host> ran with
override=sever-transport: <command>` line to stderr. That full-command log is a
deliberate exception to the "nothing secret is echoed into logs" rule: the command
is operator-typed at the override call, the line is the only trail that an override
was used, and a redacted audit trail defeats its own purpose — the redaction code
itself becomes the thing that leaks in a future refactor. The gate is configurable:
`safety.refuseSelfSevering = false` turns it off (and the guard stays on when there
is no config at all).

Scope limit, stated plainly: the gate pattern-matches the command string it is
handed. It is a guard against **careless** commands, not against deliberate
indirection - a launcher (`powershell -ExecutionPolicy Bypass -File C:\...\x.ps1`,
`bash /tmp/x.sh`) shows the gate only the launcher, never the body, and
`file_transfer` upload/`file_write`/`file_patch` can place that body on the host without
passing through the gate at all. A clean gate result therefore means "this command
string does not match a known transport-severing pattern" - it is never an approval
of what the command does inside. Deciding what a script does is still the
operator's job; the gate cannot be that job, and pretending otherwise (by parsing
script bodies, say) would trade a real boundary for a false sense of security.

Power operations are loud by design: `confirm: "yes"` is required, and any host
resolving to localhost/loopback or to an address of the machine running control-mcp
is refused outright — powering the control origin takes the server and every
transport with it.

Everything that can destroy data asks first: transfers refuse an existing destination
on either end without `overwrite: true`; `adb_input` type refuses anything outside
`[A-Za-z0-9 ._-]` so no control character reaches a shell; the destination pre-check
quotes a POSIX remote path with POSIX escaping, so `/tmp/$(reboot)` is matched as a
literal filename rather than executed (SFTP paths never go through a shell at all); a
destination that cannot be pre-checked is not claimed absent — the transfer proceeds
and the failure to check is logged.

`file_find`'s glob and search actions pass the caller's pattern, root and include through
the same POSIX escaping (and through `-EncodedCommand` on Windows), so a pattern
like `a'; rm -rf /; echo '` is matched as a literal and never executed; the only
value interpolated into a command line is `maxResults`, validated to an integer
before it gets there.

## Monitor

The `start` action polls the host's own log over SSH: Windows via `Get-WinEvent`
on the System channel at levels 1–3 (critical/error/warning) rendered as compact
JSON, Linux via `journalctl -p 3 -n 20 --no-pager -o json` with a plain-text
fallback. Cadence is `intervalMs` — default 30 s, floor 5 s, one shared interval per
monitor.

It is **poll-based, never push**: nothing is installed on the targets and stdio MCP
has no push path here. Events are queued per host and the `events` action returns and
clears them; callers drain on their own cadence. Dedupe is by record identifier
(Windows `RecordId`, journal cursor), so the same log record is never emitted twice.
`start` primes with a first poll that only records identifiers and emits
nothing, so a fresh monitor reports only what happens while it is watched.

Honest edges: the `stop` action for a host that is not watched and the `events` action for
an unwatched host both answer `BAD_ARGS` instead of an empty result that would read
as "no events" — an empty drain only means something when the host is actually
monitored. Passing `intervalMs` re-creates the monitor, which resets **every**
watched host's baseline and drops queued, undrained events; the result says so and
names any host that failed to re-attach. Queues are capped at 500 events per host,
newest kept, oldest dropped. A poll that fails or returns unparseable output yields
no events and no error (and, importantly, does not mark the baseline taken — so it
re-baselines next time instead of replaying history); capability gaps are reported by
`start` as `CAPABILITY_UNAVAILABLE`.

## Contributing

Contributions are welcome — bug fixes, hardening, tests, and documentation. Please:

1. Open an issue first for anything non-trivial, and **feature requests are welcome**
   (label them `enhancement`). Describe the behavior you want and why; honesty gaps
   and self-correcting-error improvements are especially appreciated.
2. Branch from `main`, keep changes focused, and follow the invariants in
   [AGENTS.md](AGENTS.md) — especially the honesty contract, the per-error hint
   pattern, the `.strict()` config schema, and "no secrets in the repo, ever."
3. Run `pnpm typecheck` and the test suite before opening a PR, and add/adjust tests
   so the change is covered.

### Autonomous agents

This project welcomes **AI/agent-authored pull requests** — but only when a human
has reviewed and vouched for them. Every PR must name a human sponsor and explain,
in the PR body, *why the change is correct and safe* (what it fixes, how it was
tested, and the risk to the honesty contract). A PR with no human justification, or
one that merely asserts success without evidence, will be closed. See
[AGENTS.md](AGENTS.md) for the full, machine-readable guidance.

## License

Released under the MIT License. See [LICENSE](LICENSE).
