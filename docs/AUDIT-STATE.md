# control-mcp audit state — handoff artifact

**Purpose.** This file is the seed for a fresh audit lane. It exists because a long-running auditor
accumulates beliefs about how code *used to* look, and a belief already in context stops being
re-checked. Everything below is a **map, not a source of truth**.

> **Rules for a fresh lane.** (1) The tree at `HEAD` is the only truth. (2) Every `file:line` here was
> captured by someone else at some revision — **open the file and re-read before citing it**. (3) Do
> not "remember" behaviour; grep it. (4) A finding listed CLOSED is closed — re-report only with a
> *new* reproduction that contradicts its test. (5) Do not re-litigate a DECLINED proposal without new
> facts; the reason is recorded below. (6) When you close or open something, **update this file** in
> the same work session — a stale map is worse than none. (7) **Quote `git rev-parse --short HEAD` in
> every report.** One lane described code from several commits ahead of the id it reported: the id came
> from memory, the reads came from the tree, and the mismatch would have led the lead to the wrong
> conclusion about which binary was in production.

Captured at `HEAD = 8a81bf4`. Baseline gates at that commit: `tsc -p tsconfig.json` 0;
`tsc --noEmit -p tsconfig.test.json` 0; vitest **1239 passed / 2 skipped** (69 files at `8a81bf4`;
the commit carrying this line reorganizes them into 28 test files — same 1241 cases; the two skips
are live-host cases in `test/ssh.test.ts`). Registered tools: **49** after the adb
consolidation (`fb8c92e`: 25 adb tools -> 7), pinned by `README.md` "## Tools (49)" and
the live-count ratchet in `test/tool-contract.test.ts`.

> Post-capture update: the file consolidation (8 file tools -> `file_find` +
> `file_transfer`, with `file_read`/`file_write`/`file_patch` standing alone) took the
> registry to **46**, the win consolidation (`win_firewall`/`win_defender`/
> `win_update`/`win_service` -> `win_security` + `win_maintenance`, with
> `win_events_query` staying atomic - all three later collapsed into one `win` tool) took it to
> (`shell_open`/`shell_run`/`shell_list`/`shell_close` -> one `shell` tool with
> open/run/list/close actions) took it to **41**; `README.md` "## Tools (41)"
> and the ratchet in `test/tool-contract.test.ts` pin it. Characterization tests for
> the absorbed tools landed first in `test/file-tools-characterization.test.ts`,
> `test/win-tools-characterization.test.ts`, `test/shell-tools-characterization.test.ts`,
> `test/rdp-tools-characterization.test.ts`, and `test/monitor-tools-characterization.test.ts`
> (each verified green against the pre-merge tree), so no merge can flatten a payload
> silently. From the shell unit on, that order is a standing rule: every remaining
> unit lands its characterization tests as their own commit, green against the
> pre-merge tree, before the merge commit. The rdp consolidation
> (`rdp_screenshot`/`rdp_click`/`rdp_key`/`rdp_type` -> one `rdp_input` tool with
> screenshot/click/key/type actions, `rdp_connect` staying the control plane) took it
> to **38**. Scanner limitation, recorded so nobody assumes the scans are exhaustive:
> the phantom-token scans key on snake_case regexes that require an underscore, so
> single-word tool names (`status`, `exec`, `shell`) are invisible to them; since the
> rdp unit, README name coverage is pinned by construction instead — every registered
> tool name must appear in `README.md` as a bounded token (a test in
> `test/tool-contract.test.ts`). The monitor consolidation
> (`monitor_start`/`monitor_stop`/`monitor_list`/`monitor_events` -> one `monitor`
> tool with start/stop/list/events actions) took it to **35**; the earlier DECLINED on
> that merge is superseded in the section below. One independent finding landed with
> it: re-calling `start` with a new `intervalMs` silently discards queued events and
> resets every watched host's baseline — destructive but unconfirmed, so the action
> description now says so plainly, since no gate will catch it.

## Gates (no `node` on PATH)

```
cd C:\Projects\local_mcp\control-mcp
$N = 'C:\Users\Yonneh\.dsh\dsh-runtimes\dsh-primary-runtime\dependencies\node\bin\node.exe'
& $N node_modules\typescript\bin\tsc -p tsconfig.json
& $N node_modules\typescript\bin\tsc --noEmit -p tsconfig.test.json
$env:CONTROL_MCP_DISABLE_MAIN='1'; & $N node_modules\vitest\vitest.mjs --run test/
```

## Operating constraints

- **Only the lead commits and pushes.** Children never run `git commit`/`push`. Never `git add -A` —
  lanes work concurrently in one tree; add explicit paths.
- `src/ps-sshd` is tracked source but is **not built by control-mcp's toolchain**; no usable C++
  toolchain is present. Any change there is reported *"source-only, not built, not deployed"*.
- Host rules: `r9` = **production, never send shell commands** (metadata/HTTP only). `localhost`,
  `nonexistent`, `x1-sshd` have **unset usage ⇒ treated as production**. `msi` (Windows dev bench) is
  the **lead's** box — hands off. `um780` (Linux, dev) is available for live SSH ground. Do not touch
  X1's live ps-sshd `:2222` or `C:\ProgramData\ps-sshd`.
- Report style: **actionable defect list first**, no narrative recap; label every claim *measured*
  (with command + output) vs *read-based* vs *hypothesis*. Always include **suggestions / easy wins**.
- Honesty invariants that have bitten before: silence ≠ power state; sending a magic packet ≠ a wake
  happening; unset `usage` ⇒ production; "accepted" ≠ "advertised"; refuse rather than trim; a fix with
  no deterministic test must say so plainly — and **do not claim a test is impossible without trying**
  (see SENTRY-1, where that claim was wrong).

## OPEN queue (verify each against the tree before starting)

| id | where | what |
|---|---|---|
| **STORE-1r** | `src/hosts/store.ts` `upsert` merge | **LANDED `fdc39ea` (auditor2).** `upsert` now detects an address change and drops address-derived observed facts (`hostname`/`lanIp`/`mac`) unless the patch re-supplies them, logging to stderr; `host_remember` surfaces the drop in text + `structuredContent` (`addressChanged`, `droppedObservedFacts`). Operator-declared fields (`os`, `description`, `usage`) survive. Tests: `test/hosts.test.ts` (+4), registry-level address-change (3, via fakeServer). |
| **MON-3** | `src/tools/registry.ts` `monitor_events` per-host branch | **LANDED `fdc39ea` (auditor2).** Per-host and all-hosts drains now report the `primed` state in text and `structuredContent`; an unprimed host's empty drain says *NOT YET PRIMED… not evidence of a quiet host*. Prerequisite fix: `EventMonitor.ensureHost()` (`src/transports/monitor.ts`) so a runtime-registered host can be watched at all (the host map was a startup-only snapshot). Tests: `test/monitor.test.ts` (4). |
| **WAKEWATCH-OVERFLOW** | `src/transports/wakewatch.ts` MAX_WATCHES branch | **LANDED `fdc39ea` (auditor2).** The overflow path dropped the watch's timer/status but left the entry in the map (a zombie that counted against the cap forever). Now `delete` + `drop`. Test: `test/power.test.ts` (+1, 32 watches → `list()` stays 32, snapshot null). |
| **ADB-LISTDEVICES** | `src/transports/adb.ts` `listDevices` (~:247) | **LANDED `fdc39ea` (auditor2).** `adb devices -l` failing (non-zero exit) or dying (kill/timeout → no exit code) returned `[]` — `adb_status` reported "0 device(s)", an optimistic zero where the honest answer is "enumeration failed". Now throws (`REMOTE_ERROR`; missing binary → `CAPABILITY_UNAVAILABLE` + hint). Exercises only the `adb_status` caller. Tests: `test/adb.test.ts` (5). Residual **CLOSED this round** (auditor2, uncommitted, base `52a8d54`): `spawnWait` now captures `spawnErrorCode` like `spawnAdb`; `pullFile`/`pushFile` null-exit-without-timeout map ENOENT to `CAPABILITY_UNAVAILABLE` + install hint (a kill still reads REMOTE_ERROR "did not complete"; an ordinary non-zero exit keeps the old "failed" shape); `recordScreen` distinguishes `adbExec`'s `missing` flag — a spawn failure is a capability absence ("could not start"), not the truncated-clip story. A missing binary never reads as an empty result or a silent success on any path. Tests: `test/adb.test.ts` (+5, "spawnWait null-exit paths"). |
| **SANITIZE-3** | `src/sanitize.ts`; `src/errors.ts` | **FIXED IN WORKING TREE (auditor2, uncommitted, base `52a8d54`).** The `sanitized` marker was derived ONLY from the text block's counts, so a result whose text was clean but whose `structuredContent` carried escaped remote bytes was sanitized with NO marker — a programmatic consumer reading `structuredContent` saw no disclosure. Fix: new `sanitizeUnknownReported()` returns `{value, escaped, crlfNormalized}` (same bounded shape); both `toolText`/`toolError` derive `altered` from text OR structured and attach the marker when either surface altered. Marker counting is the UNION of both surfaces: the same source character appearing in the text block AND in `structuredContent.message` counts once per surface, so the landed S4 pin for `toolError('BAD_ARGS','oops\x1b')` moves `escaped: 1 → 2` (deliberate; the test comment records why — an altered result's count must never under-report). Clean results stay byte-identical, including no `structuredContent` when there was no `extra`. Tests: `test/sanitize.test.ts` S4b (+5) + S4 updated; `test/errors.test.ts` unchanged (31 pass). |
| **PS-SSHD-CMD_SERVE** | `src/ps-sshd/src/audit.h`, `audit.cpp`, `server.cpp`, ps-sshd `README.md` | **FIXED IN WORKING TREE (auditor2, uncommitted, UNCOMPILED — source-only, not built, not deployed).** The last stderr-only warning surface in a headless process: every `cmd_serve` startup-failure site now also writes one Windows Application event log entry via a new thin exported wrapper `report_startup_failure()` (the event-log half of `report_audit_failure` extracted into a shared `write_event_log_entry`; same source `ps-sshd`, event ID 100, ERROR level). Sites: config resolution, the three job-object warnings, host-key load, `ssh_init`, invalid `PS_SSHD_IDLE_GRACE_MS`, `ssh_bind_new`, bind/listen failure, `ssh_new()` failure. `GetLastError()` is captured once per site and used in BOTH the stderr line and the event message. No sentinel file — that one is specific to a broken audit trail. README documents the path. UNCOMPILED: the orthodox event-log trio + the new call sites must be verified at the first real build. |
| **PS-SSHD-KEYGC** | `src/ps-sshd/src/install.cpp` `cmd_keygc` | **FIXED IN WORKING TREE (auditor2, uncommitted, UNCOMPILED — source-only).** keygc silently skipped every ssh-dir entry not matching `<host>-<date>-secret[_N]`, so the pair summary could look complete while foreign/fresh-named keys were invisible to classification. It now counts skipped entries and prints one note line giving the count and the expected name shape. CAVEAT: this round's work order named the residual only as "keygc fresh-name warning" with no further detail; this is the reconstruction from the closest code site (the silent `continue` at the scan). If the lead's original finding pointed elsewhere, drop this hunk — the TS-side gates are unaffected. |
| **FILE-ENC-1** | `src/tools/registry.ts` file_read/file_patch/file_write; `src/transports/ssh.ts` readRemoteFile; new `src/transports/utf8.ts` | **LANDED `2120b16` (base `c30519d`; auditor2).** DATA LOSS measured: `file_patch` decoded invalid UTF-8 as U+FFFD and re-encoded — `caf\xe9?` patched `caf`→`CAF` came back `43 41 46 ef bf bd 3f 0a`, reported success. Fixes: strict-UTF-8 gate in **both** file_read and file_patch (patch refuses and writes NOTHING; hint → file_download); NUL gate kept separate (NUL is valid UTF-8); file_read reports `lineEnding` (lf/crlf/mixed/none) + `bom` + `bytesRead` in text header AND structuredContent; file_patch preserves a leading BOM on write-back (decoder strips it), reports `bytesWritten` in BYTES (was UTF-16 code units), discloses line-ending style changes, and its not-found error names CRLF when an LF-only oldString cannot match CRLF content; file_write samples the existing target's head (64 KiB, bounded) and discloses style changes incl. append, reporting sampling failure honestly. ssh.ts `readRemoteFile` cut at a codepoint boundary via new `cutAtCodepointBoundary` (was raw `subarray`: maxBytes=179 on a €-file yielded 59€ + a phantom U+FFFD); exec `decodeCap` already walked back (verified by test) and now shares the same helper. adb.ts caps are chunk-granular — no subarray cut on any output path, so no split is possible there (stated, not "fixed"). Tests: `test/file-encoding.test.ts` (18 + 10), `test/ssh-shell-stream.test.ts` (4). Red-before captured for every behavioural fix. Lead-review follow-up (same session): append-to-nonexistent pinned to create the file (`statRemote` null = "no file", not an error); a genuine stat failure now aborts before any write and the error says *nothing was written* (fail-closed kept, guarantee pinned). |
| **SANITIZE-1** | all tool results; new `src/sanitize.ts`; `src/errors.ts`; `src/transports/ssh.ts` openShell | **LANDED `2120b16` (auditor2).** Measured on um780: piping `printf 'A\033[31mRED\033[0m\007B\010C\rD…'` through `exec` delivered RAW CSI/OSC/BEL/BS/CR/U+202E/ZWSP/U+2028 into the transcript. Now ONE sanitizer (`src/sanitize.ts`) applies inside `toolText` AND `toolError` to the text block AND recursively to `structuredContent` strings (keys included) — 100% of in-process results route through those two builders (grep-verified, source-pinned). Policy: keep TAB/LF; escape C0/C1/DEL, \p{Cf} (zero-width, bidi, BOM/ZWNBSP, word joiner…), \p{Cs} (lone surrogates), U+2028/2029, U+FFFD → visible ASCII (`\xNN`/`\uNNNN`/`\u{…}`); U+FFFD labeled UNDECODABLE-BYTES, never content; bounded summary `[N non-printables escaped: 2×ESC, 1×BEL]` (≤5 classes + "+k more"); category-based so café/日本語/🌍 pass untouched. **One-way tradeoff documented** (README honesty model + sanitize.ts header): escaped text written back is literal backslashes — corrupted-but-visible beats invisible reordering; file_patch fails to MATCH (refuses) rather than corrupt. openShell now uses per-stream `StringDecoder` (chunk-split multibyte no longer yields U+FFFD phantoms). Tests: `test/sanitize.test.ts` (new, 22) incl. plumbing pin, ratchet with an INDEPENDENT forbidden-codepoint walker over every string in exec/file_read results, and source pins. Lead-review follow-up (same session): CRLF pairs now normalise to LF with disclosure (`N×CRLF→LF`) — Windows hosts emit CRLF through every channel and escaping each one would bury signal; LONE CRs (incl. the first CR of `\r\r\n`, CR-only endings) still escape as `\x0d` (the overwrite vector). The nested-summary gap (structuredContent strings are escaped WITHOUT a per-string summary; only the text block carries the note) is stated in the `sanitize.ts` header next to the private-use/unassigned gap. The openShell `StringDecoder` fix originally had NO unit test (labelled as such on purpose); the follow-up session added flush-on-close AND its unit test (`test/ssh-shell-stream.test.ts`, uncommitted) — see SANITIZE-2. |
| **BYTE-EXACT-PIN** | `file_upload`/`file_download`/`adb_pull`/`adb_push` | **VERIFIED unchanged (pin, not a fix).** The transfer seams never decode/re-encode: hostile fixture (NUL, ESC-CSI, CRLF, lone 0x85, valid 2-byte UTF-8) arrives byte-identical; argv/paths pass through verbatim; reported sizes are measured. `test/file-encoding.test.ts` (4) pins this. Admitted gap: byte fidelity of ssh2 `fastPut`/`fastGet` and of the adb binary itself happens outside this process and cannot be pinned here. |
| **SANITIZE-2** | `src/sanitize.ts`; `src/errors.ts`; `src/transports/ssh.ts`; `src/tools/registry.ts` (file_write description) | **FIXED IN WORKING TREE (auditor2, uncommitted, base `2120b16`) — reviewer follow-ups.** S1: `\p{Cn}` (unassigned) now escaped — the old "cannot be enumerated without a range table" rationale was MEASURED FALSE (`/\p{Cn}/u.test('\u0378')` is true in Node 24); `\p{Co}` ruling recorded in the header: private-use stays UNescaped (renders visibly, legitimate font-glyph uses), not an oversight. S3: header states the Zs/Mn keep-ruling (NBSP/U+3000, variation selectors render; Zs copy-fidelity caveat). S4: altered results carry `sanitized: { escaped, crlfNormalized }` on structuredContent for programmatic consumers (nested strings are escaped without per-string summary — the marker is the signal). S7: openShell's per-stream StringDecoder is FLUSHED on channel close (`decoder.end()`), so a stream ending mid-sequence surfaces the tail as labeled U+FFFD instead of dropping it; first unit test `test/ssh-shell-stream.test.ts` (3; fake-channel pattern from the exec-blackhole cases, now in `test/ssh.test.ts`). S2: file_write description warns it is a blind overwrite of the one-way view and points at file_download/file_upload for byte-exact round-trips (no escape-pattern sniffing — false positives on files that document escapes). S9 verified, NOT a defect: file_read's description already states the valid-UTF-8 requirement (registry.ts:1451) — the reviewer had read a pre-edit snapshot. |
| **PS-SSHD-Loud** | `src/ps-sshd/src/audit.cpp`; `src/ps-sshd/README.md` | **FIXED IN WORKING TREE (auditor2, uncommitted, UNCOMPILED — no toolchain; source-only).** The lead's `9978b60` claim that an audit-append failure "cannot silently stop the audit trail" is FALSE for the deployed configuration: ps-sshd runs as a Task Scheduler SYSTEM task with no console, stderr + OutputDebugStringA reach nobody (the crash filter at server.cpp:52-54 already gives up on an invalid stderr handle — the codebase knew). Fix: new `report_audit_failure()` in audit.cpp, one-shot per failure class per process, wired into BOTH the rotation-failure and append-failure warning blocks: (1) Windows Application event log, source `ps-sshd`, event ID 100, ERROR level (`RegisterEventSourceW`/`ReportEventW`/`CloseEventLog`; works as SYSTEM; a failed source registration — unprivileged dev run — skips silently); (2) sentinel `<state>\audit-failure.flag` next to the audit log, overwritten each run, carrying what failed / log path / GetLastError / event-log outcome. stderr + OutputDebugString kept for interactive runs. README "Audit log" section documents where to look. UNCOMPILED: API usage is the orthodox trio, verified by reading, MUST be verified at the first real build. Startup failures (bind/ssh_new) out of scope: they exit non-zero and are visible via the task's last-run result + RestartOnFailure. |
| **PS-SSHD-CARRYOVER** | `server.cpp` pump_sftp + OPEN path + cmd_serve job object; `util.cpp` write_file + ensure_dir; `config.cpp` --ssh-dir/--program-dir | **TRIAGED IN WORKING TREE (auditor2, uncommitted, UNCOMPILED — source-only).** All six carryover claims adjudicated against the code BEFORE any edit; five fixed, one marked unconfirmed. **(1) pump_sftp teardown hazard — PARTIALLY VERIFIED, TRIGGER UNCONFIRMED, hardening only.** The blocking read inside `sftp_get_client_message` does run packet callbacks (the codebase's own comment at `Chan::sftp_inflight` says "observed live" — for `cb_sftp_data`), `reap_chan` frees `c.sftp` and zeroes the counters, and `pump_sftp` had NO mid-loop re-check — so IF a CHANNEL_CLOSE/EOF callback re-enters there, `--sftp_pending` underflows (size_t) and the next iteration calls `sftp_get_client_message(nullptr)`. But close/eof re-entering that window is not proven from source (only the DATA callback is documented), so per the review rule this stays UNCONFIRMED: added the unconditional-safe guard `if (c.closed.load() \|\| !c.sftp) break;` after the call, labelled hardening, not a fix of a proven bug. **(2) Double CloseHandle, OPEN path — VERIFIED, FIXED.** `SftpHandle::make_file` transfers ownership (`sh->file = h`; destructor closes), so the explicit `CloseHandle(file)` on the `sftp_handle_alloc`-failure path double-closed the same value — live hazard if the handle value is recycled by another thread's CreateFile in between. Removed; the OPENDIR path (:925-929) was indeed correct (unique_ptr alone). **(3) write_file flush — VERIFIED, FIXED.** The bool check ran BEFORE the ofstream destructor's flush; small payloads (private keys — install.cpp:397/:872) sit fully buffered, so a flush/close failure (disk full, quota) was reported as success. Now `flush()` + `close()` are checked explicitly. **(4) ensure_dir ERROR_ALREADY_EXISTS conflation — VERIFIED, FIXED.** CreateDirectoryW returns that error for a FILE at the path too; a file where the state dir should be was treated as "ready". Now the error is accepted only when GetFileAttributes proves FILE_ATTRIBUTE_DIRECTORY (both the direct path and the parents-retry path). **(5) cmd_serve job-object degradation — VERIFIED, FIXED.** The old `&&` chain was SILENT on `SetInformationJobObject` failure and on `CreateJobObjectW` failure (only Assign failure warned, stderr-only). All three failure modes now warn with GetLastError. Caveat recorded: under the deployed headless task those stderr warnings are invisible — same class as PS-SSHD-Loud; exporting the event-log channel to cmd_serve is a proposed follow-up, not done here. **(6) --ssh-dir/--program-dir relative-path asymmetry — VERIFIED, FIXED.** Both now refuse relative paths with the same rule and rationale as --state-dir (config.cpp S8/F9); a relative --program-dir is the sharpest case: the task XML's Exec/Command path resolves against Task Scheduler's OWN working directory, silently pointing the scheduled task at a different exe than the one installed. All six verdicts are read-based; nothing was compiled (no toolchain). |
| **PS-SSHD-2** | `authz.cpp` tokenizer (~:36-52) + malformed-line path (~:83, :88) | **Repro claim corrected (auditor2, read-based): the line is NOT skipped.** Traced `command="echo hello" ssh-ed25519 AAAA…` through `tokenize`: the mid-token quote only garbles the option tokens (`command="echo` + `hello"`); the bare `ssh-ed25519` is still found as key type and the blob still decodes — the key parses with garbled `options`. Since options are never enforced (documented ruling, `README.md:125-126`), there is no today-impact. **Sentry3: re-check before acting on the old claim.** The silent-skip half IS real: lines with no key type or a non-base64 blob are dropped at `:83`/`:88` with no count or log. Optional follow-up (not done): warn at load with a count of unparsed non-comment lines. | [READ] |
| **PS-SSHD-3** | `server.cpp:339`, `:1909`, all `audit_sftp_op` sites | **LANDED `9978b60` (auditor2, UNCOMPILED — no toolchain here; source-only); CLAIM CORRECTED — see PS-SSHD-Loud.** The stderr + `OutputDebugStringA` warning is only observable under an interactive `serve` with a console; the DEPLOYED Task-Scheduler SYSTEM configuration has no stderr sink (the crash filter at `server.cpp:52-54` already knows this and gives up when stderr is invalid), so in production the failure is still silent. `audit_append` failures now emit one stderr + `OutputDebugStringA` warning per process (mirrors `rotation_warned`), covering all ~70 call sites at once; the bool return is unchanged and the session is never failed. `audit.h` comment corrected (it claimed failures were "reported by the caller" — none were). Verified: every `audit_append` call site ignores the bool; `key.options` is written but never read anywhere. | [READ] |
| **PS-SSHD-4** | `server.cpp:1915-1916` → `:1943-1945` | **LANDED `9978b60` (auditor2, UNCOMPILED — source-only).** `ssh_new()` failure now prints to stderr, frees the bind, finalizes, and returns 1 instead of falling through to `return 0`. Argued against sleep-and-continue: an allocation failure leaves nothing useful to serve, and a retry loop would tight-spin or need backoff state the loop does not have; a visible non-zero exit lets the task manager react. Note: the post-loop `ssh_bind_free/ssh_finalize/return 0` is now unreachable (no `break` left) — kept as a defensive net; MSVC default warning level does not flag it (no `/W4`/`/WX` in CMakeLists). | [READ] |
| **PS-SSHD-5** | `install.cpp:612`, `:328-335`, `:569` | **Contract proposed, NOT changed (needs lead ruling).** Verified: 40×200 ms probe → "NOT YET" text but `return 0` at `:612`/`:586`; non-admin `runas` relaunch prints "Relaunching elevated" and `return 0` at `:335` with the real install detached; `port_open` is only used post-create (`:569`), no pre-create bind. Proposal (honesty-contract-driven): `0` = installed **and** verified listening; `1` = hard failure (unchanged); `3` = created-but-unverified (probe never succeeded); `4` = elevated relaunch requested, outcome unobserved by this process. Rationale: exit codes must not claim more than was measured — today `0` conflates "verified listening", "never listened", and "I only opened a UAC prompt". Pre-create try-bind (fail fast on occupied port) is agreed-correct but touches Winsock control flow; delivered as a report patch rather than a tree edit (no compiler here). | [READ] |
| **PS-SSHD-doc** | `DESIGN.md:192-197` | **Step 5 LANDED `9978b60`; step 6 corrected in working tree (uncommitted)** — step 5 now describes the `/Create /XML` path (BootTrigger, PT0S limit, battery-allowed, StartWhenAvailable, RestartOnFailure 1min×999, SYSTEM/HighestAvailable principal), matching `install.cpp:493-538`; step 6 said "TCP-probe the port up to 5 s" while the code waits 40×200 ms ≈ 8 s (`install.cpp:568-570`) — text now matches the code. Also restored: `audit.cpp` trailing newline lost in `9978b60` (working tree). **Residuals CLOSED this round** (auditor2, uncommitted, base `52a8d54`, UNCOMPILED — source-only): (a) the README audit-event list was incomplete — it omitted the whole SFTP family (`sftp_op`/`sftp_error`/`sftp_read_error`/`sftp_protocol_error`), `auth_hash_failed`, `auth_state_rejected`, `channel_request_rejected`, `subsystem_rejected`, and `conn_closed_client`/`conn_closed_idle`; the list is now complete against a grep of every `audit()`/`audit_append` event name in `src/ps-sshd/src`. (b) `auth_state_unreadable` implemented: the stated blocker ("runs before any Conn exists") is FALSE against the tree — `load_authorized_hashes` is called only from `cb_auth_pubkey` where `conn` exists. It now takes a `readable` out-param, and `cb_auth_pubkey` audits `auth_state_unreadable` (user + key hash) when the trust file cannot be read. Auth behaviour is UNCHANGED: an unreadable trust state still denies every key (fail closed); the trail now distinguishes "no keys match" from "broken trust state". UNCOMPILED — verify at first build. **(Correction, later unit):** the "complete against a grep" claim in (a) was itself not backed by a mechanical grep — re-deriving the event names from every `audit()`/`audit_append` call in `src/ps-sshd/src` shows the README still omitted `shell_request`, `subsystem_open`, and `subsystem_open_failed` (`cb_subsystem_request` at `server.cpp:660` is the callback NAME, not an event). README list reconciled mechanically; the overclaim also lives in the `8a81bf4` commit message, which is immutable history — this line is the living record. Same unit: `write_event_log_entry`'s `ReportEventW` call passed the message array in the `dwDataSize` slot (hard compile error; the reviewer's proposed `…, 0, 0)` fix left it there) — corrected to `(…, 1, 0, strings, nullptr)` per the SDK signature; sentinel + event-log error fields relabelled "last error at report time, if any"; README gained a "First real build must exercise" list; `audit.h`'s "never throws" softened to intent-not-measurement. UNCOMPILED — source-only. | [READ] |
| **D3** | `safety.ts` Windows branch | `-like` case/semantics divergence vs the POSIX branch. Deliberately divergent and documented; follow-up only if a real mismatch is demonstrated. **CLOSED this round** (auditor2): the row's `where` pointer is stale — `safety.ts` contains no `-like` (measured: repo-wide grep; the only `-like` sites are `fileops.ts`' Windows glob branch and its registry descriptions). The divergence is fileops' case-insensitive `-like` vs case-sensitive `find -path`; deliberate (PowerShell default), never demonstrated as a real mismatch, and the case dimension is now explicitly documented in root `README.md` (file_glob bullet). |
| **F1 / F3** | `safety.ts` | `kill -name sshd` named-arg over-breadth; and the fail-safe over-refusal (a program at a path whose args merely begin with a sink verb). Both documented, fail-safe by design. Close only on real operator need. **Re-verified this round** (auditor2): F1's named-arg residual at `safety.ts:99-107`, F3/WIN_PATH's over-refusal residual at `safety.ts:52-64`. No operator need presented → stays open per its own criterion. |
| **WIN_PATH** | `safety.ts` | Drive-root handling in the optional `WIN_PATH` prefix. **CLOSED this round** (auditor2) as a verified documented residual: `safety.ts:52-64` states the over-refusal ("a program at such a path whose arguments merely BEGIN with a sink verb … is refused") and why it is fail-safe per AGENTS.md. No code change warranted. |
| **ADB-GATE** | `src/tools/registry.ts` `adb_exec` | **OPEN — recorded during the adb consolidation (auditor2), lead-ruled preserved.** `adb_exec` executes device shell commands WITHOUT the `safetyGate`. The gate is host-scoped by construction (it requires a `ResolvedHost` with `transport: 'ssh'` and `host.os`); an adb device is not an SSH host, so the existing gate cannot wrap it — a category difference, not an oversight. Preserving today's ungated behavior exactly was the consolidation ruling; changing it is a design decision, not a mechanical change: an adb-side ruleset (which device commands are sinks — `pm clear`? `input keyevent POWER`? `adb root`?) plus refusal tests would be needed. Follow-up if desired: enumerate adb sink commands and decide. |
| **DRYRUN-FOLLOWUP** | merged action tools (`registerActionTool`) | **OPEN — recorded during the adb consolidation (auditor2), lead declined for now.** A `dryRun` mode was raised and declined at consolidation time (the `{description, args}` wrapper is its natural home — a sibling field). A dry-run is a behavior change deserving its own argument (what "executed but not applied" means per action, which actions qualify, how the refusal surfaces) — deliberately not folded into the merge. Recorded so it is not lost. |
| **CONFIRM-1** | `win` actions (`set_profile`, `add_allow_rule`, `remove_rule`, `realtime_set`, `signature_update`, `install`; ex `win_security` / `win_maintenance`), `file_write`, `file_patch` | **OPEN by decision — recorded by the lead; gates deliberately left unchanged, and this blocks nothing.** the `power` tool requires `confirm:"yes"` on its destructive actions only (`shutdown` / `reboot` / `cycle`; `wake` and `status` are ungated, and extending the gate to them would itself be a behaviour change) and it is the only place requiring it; refusing a firewall profile, disabling Defender real-time protection, opening an inbound port, `install`, and truncating a remote file (`file_write` with empty content) require none, and `overwrite:true` is a clobber guard, not an intent confirmation. Adding gates is a behaviour change to callers' automation, so it was not done unilaterally in the middle of a name-consolidation campaign. Invariant pinned meanwhile: `requiresDescription` is an intent LABEL and is never a confirmation — a merge must not let the description ratchet be read as, or substituted for, a confirm gate. |

## CLOSED — do not re-report without contradicting evidence

- **FIELD-A / integrity SID ordering** (`d962da7`) — `windowsIntegrityLabel` uses **ordered** thresholds
  (≥16384 system, ≥12288 high); `isPrivileged` is the single source of truth; the old
  `includes('elevated')` substring trap is pinned. `test/privilege-classify.test.ts` covers
  System-as-elevated, multi-line max, Medium/Low, no-label. No sshd-specific hint text remains.
- **FIELD-B / POWEROPS-2 verdict** (`ecb410f`, `d0a9b36`) — reboot cycles send **no** wake packet and
  verdicts never infer *why* an address answered.
- **POWEROPS-1 / POWEROPS-3** (`e77247b`) — tracking re-checked after every await; `stop()`/`dispose()`
  can no longer be overwritten by a resuming sequence.
- **PS-SSHD-1** (`fde5950`, **source-only, not built, not deployed**) — `install` writes scheduled-task
  settings explicitly (no 72 h limit, restart-on-failure, battery-agnostic) instead of inheriting
  `schtasks` defaults. Note: `RestartOnFailure` persists via the XML path; the CIM cmdlet silently
  dropped it (measured twice on Windows). Live MSI task was corrected by hand to 4 of 5 settings —
  restart-on-failure is **still missing there** until a rebuilt binary is deployed.
- **STORE-2** (`ee1574f`) — `upsert` refuses when any identifier a patch claims (name, address, alias,
  alternate) already resolves to a **different** entry, naming both entries. See the live repro below.
- **Fail-closed classification** (`ee1574f`) — `toResolvedHost` always carries the resolved `usage`
  plus `usageDeclared`, so an unclassified host is visibly `production` to a consumer testing
  `h.usage` rather than `undefined`.
- **SENTRY-2 / address charset** (`ee1574f`) — store door refuses an address whose first char isn't
  alphanumeric or whose remainder leaves `[A-Za-z0-9._-]`. **Defence-in-depth**: inert today, the only
  CLI consumer of an address is the guarded `net` (action "probe") ping. Config seeds that collide are skipped and
  reported instead of bricking startup. `save()` uses a pid+time-unique tmp path.
- **MON-1** (`ee1574f`) — `monitor_events` refuses for an unwatched host, stating that an empty drain is
  not "no events"; `listWatched()` reports `primed`. Residual → MON-3.
- **MON-2** (`ee1574f`) — sink-policy text no longer claims records "can never be emitted twice":
  identifier dedup (Windows `RecordId`, journald `__CURSOR__`) vs a **capped** content-hash fallback, with
  both failure directions stated (re-emission after eviction; suppression of a new line matching a
  remembered one).
- **SENTRY-1** (`ee1574f`) — the `getConnection` race now has a **deterministic** test
  (`test/ssh-channel-death.test.ts`: temp `CONTROL_MCP_KEYS_DIR`, fresh-key registry → skipped-young, no
  network, `Client.prototype.connect` spy; two concurrent first-connects → identical rejection object,
  one `connect`). Non-vacuity proven by temporarily reverting the fix → RED → restoring → GREEN. This
  **retires** the earlier claim that no deterministic test was possible.
- **SDK-boundary scope** (`ee1574f`) — measured: `validateToolInput` (`@modelcontextprotocol/sdk` 1.32.2,
  `dist/esm/server/mcp.js:216-235`) throws `McpError(InvalidParams)` → JSON-RPC **-32602** carrying the
  zod message; not result-shaped. The hint guarantee covers `toolError`-built refusals (100% of
  in-process paths); schema violations are outside it **by design**; tools without an `inputSchema` skip
  validation entirely (`mcp.js:221-223`). `test/tool-contract.test.ts` fails any permissive
  registration.
- **Hint ratchet** (`ee1574f`) — `ERR_CODES` is the runtime source of truth (`as const satisfies`),
  `ErrCode` derives from it, tests enumerate it, non-empty guards on both sides, and `toolError` plumbing
  is pinned for **every** code with and without override.
- **PINS** (`ee1574f`) — exec-level `openChannel` blackhole test; first-draw success must cost exactly
  one draw.
- **Earlier cycles** — KEYS-1 purge guard `activeEntry` (`a1a59cb`, `purge.ts:181`; the **last**
  bare-id-vs-filename site in `src`); SSH-1 `openChannel` deadline + `keepaliveCountMax: 3` (`c3493b5`);
  D1 segment-before-normalise and D3 glob collapse (`738db76`); safety F1–F4 (`1eabc62`); 51-byte
  public-blob shape refusal (`1293431`); honesty batch (`47142b1`); tool merge into `host_power(action)`
  (`f31667a`); pooled-but-dead client closed by identity-checked eviction in `ssh.ts`.

### The STORE live reproduction (keep this shape in tests)

`host_remember(name="msi-2222", address="MSI", …)` on a store holding an entry **named** `msi`:
`get("MSI")` matched the entry `msi` **case-insensitively**, the patch merged into it, the requested name
was **silently dropped**, `msi`'s address became the hostname, and a throwaway description then persisted
across two further updates. The only disclosure was the name printed in the result line. Test the
**name-vs-address case-insensitive collision** specifically — alias-vs-name is a weaker proxy that misses
the real failure.

## DECLINED / DOCUMENTED-AS-IS — reasons, so they are not silently reopened

- **Permissive-schema pre-parse** (own hint on SDK-level zod refusals): **DECLINED.** Would require
  registering generic schemas, degrading `tools/list` for all 67 tools — the primary way agents learn to
  call them — to improve wording on already-invalid calls. Locked by the schema-exactness ratchet.
- **Static scan of every `throw new ControlError(` for a known code** — skipped: hint-less throws are
  legitimate because `DEFAULT_HINTS` backfills every code; the runtime completeness pin is the signal.
- **`monitor_*` merge** — declined on payload-coherence grounds (different result shapes, not
  different verbs). The **`file_glob`+`file_list` merge** was declined here and later landed as
  the `file_find` action tool (list/glob/search) in the file-domain consolidation. Tool count 67,
  down from 69.
  **SUPERSEDED by lead decision (monitor unit):** the per-member verbatim payloads dissolve the
  payload-coherence objection — each action kept its own result shape and honesty surface, pinned
  byte-identically by `test/monitor-tools-characterization.test.ts` before the merge landed.
  Recorded here rather than deleted, so the reversal is auditable.
- **D2 diagnosis chain** — the corruption hypothesis was **MEASURED FALSE**. Do not resurrect it.
- **Gate indirection** — the self-sever gate matches the **command string**; a launcher (`powershell
  -File …`, `bash /tmp/x.sh`) shows it only the launcher, and `file_transfer` (upload)/
  `file_write`/`file_patch` can place a script body without ever passing the gate. Documented in
  `AGENTS.md`; we do **not** attempt to parse script bodies. A clean gate result is never approval
  of what a script does inside.

## Measured NON-reproductions and negative results (so they aren't hunted again)

- **POWEROPS-2's specific false verdict did not reproduce live.** Two real Windows reboot cycles
  (`offWindowMs=180000`) both observed silence and completed (`silent +27s` / `silent +24s`). The
  predicted "did not take effect" outcome never appeared. What **did** reproduce is the wake-attribution
  wording, fixed in `ecb410f`.
- **A pooled SSH client survives a peer reboot as a half-dead socket**: the first `exec` can time out
  while `host_status` already reports READY. Retry once before concluding anything. Not treated as a
  defect — it is the documented eviction path on next use.
- **ssh2 ed25519 keygen defect is upstream and unfixed** (leading-zero strip after `readString` returns
  the BIT STRING verbatim): `mscdex/ssh2` #1390/#1513/#1514/#1537 and three competing open PRs (#1515,
  #1533, #1536), **none merged**; raw `master/lib/keygen.js` still strips at two offsets. Our retry plus
  the 51-byte shape refusal is long-lived mitigation. Measured damage: **297 damaged in 76,000 draws =
  0.3908%** against 1/256 = 0.390625%.

## CAMPAIGN (tool consolidation): 67 -> 28 landed, target ~23

All nine domains consolidated. Final census, measured by importing `build/tools/registry.js`
against a temp `CONTROL_MCP_HOSTS_PATH` and counting `registerTool` calls: **30**.

| domain | before | after | commit |
|---|---|---|---|
| adb | 25 | 7 | `fb8c92e` |
| stragglers (description-first) | - | - | `144f8ab` |
| file | 8 | 5 | `e97c15d` |
| win + shell | 4+4 | 2+1 | `5d1ae27` |
| rdp | 5 | 2 | `4ffd607` |
| monitor | 4 | 1 | `5e7cd71` |
| power | 3 | 2 | `707345f` |
| host | 5 | 2 | `2f92f4b` |
| net | 3 | 2 | `3474fb9` |
| power+wol+status | 3 | 1 | `this commit` |
| net | 2 | 1 | `this commit` |
| win | 3 | 1 | pending (unit 3) |
| adb | 7 | 6 | `this commit` (adb_screen into adb_media) |
| status -> host_probe `overview` | 1 | folded | pending (unit 5) |


The ratchet is now uniform: every registered tool has `description` as the first key of
`inputSchema` except those whose action set forces nesting, and `FIRST_KEY_EXEMPT` was
deleted once `host_remember` stopped existing. Buckets move with each merge; current identity
is descriptionFirst + pendingDescription === tools.size (23 + 5 = 28). The noSchema bucket is
tool reappears. Every retired name is absent from src and README by word-boundary scan,
and every live name appears in README as a bounded token.

**Test suite, same campaign:** 39.58s -> ~1.1-1.3s fast tier (`48f9e78`, `8c4ecde`), split
into `pnpm test` (budgeted by `scripts/check-test-budget.mjs`, 1400ms) and
`pnpm test:integration` (12 cases that need real processes/clocks). 1369 passed + 2
pre-existing skips, no assertion lost (3095 -> 3101 expect sites across the host merge).

Still open, deliberately, none of it blocked on anyone:
- **ADB-GATE**: `adb_exec` runs device shell commands without `safety.checkCommand`, unlike
  every SSH command path. Preserved by ruling; tightening it is a behaviour change.
- **CONFIRM-1**: confirm gates cover power only; security-reducing mutations
  (`win` mutating actions, `file_write` truncation) do not require confirm. Open by decision.
- **ps-sshd C++** lands unverified-by-compilation: no toolchain in this environment.
  Scope limit on that subproject, not a dependency on anyone.
- **Merge declinations, updated as the campaign moved on.** Two that were made on
  "rename without behaviour change" grounds have since been OVERRIDDEN by the
  consolidation objective and landed: `wol_wake`/`power_status` into `power` (now one
  tool with actions shutdown|reboot|cycle|wake|status, confirm kept on the destructive
  three only) and `net_probe`/`net_local` into a single `net` (probe|arp|cdp). The
  original objections are kept here because they were correct engineering judgements at
  the time - no host to resolve, a different state machine, a shared reader, and nesting
  one already-merged tool inside another - and the record should show what was weighed,
  not just what shipped.
- **Still declined on purpose**: `status` into `host_registry` (registry-wide sweep vs
  host-scoped probe - folding it there would change what the action means; the
  objective's host count is met instead by giving `host_probe` an `overview` action
  whose body is the old `status` tool verbatim), and `adb_input` into `adb_ui` (both
  expose a `tap` action; merging would force renaming a public action).
  (query)` (different data source, different failure modes).

## Environment facts a fresh lane will need

- **Deployed ps-sshd binaries predate the source.** Both `msi` and `X1` run a build from **before** the
  XML task-registration fix, so operator measurements of those boxes (`PT72H`, `DisallowStartIfOnBatteries
  =True`, `StopIfGoingOnBatteries=True`, `StartWhenAvailable=False`, `RestartCount=0`, and `cd /` being
  accepted) describe **pre-fix behaviour**, not `HEAD`. HEAD registers the task with `/Create /XML`
  (`install.cpp:508-556`: `ExecutionTimeLimit=PT0S`, battery flags false, `StartWhenAvailable=true`,
  `RestartOnFailure Interval=PT1M Count=999`, BootTrigger, `S-1-5-18`/HighestAvailable). Behaviour that
  differs between deployed and `HEAD` includes bare `/` at REALPATH, which HEAD **rejects**. **Redeploy
  needs a C++ toolchain that does not exist in this environment.** ps-sshd is part of *this* repo, so its
  source changes land unverified-by-compilation and their commit messages say so. Scope, so this is never
  quoted as a blocker: that constrains the ps-sshd subproject only. It does not gate, delay, or invalidate
  any part of the MCP-server audit, which is TypeScript and fully verifiable here — nobody is required to
  build or deploy anything for this work to be correct. The only consequence is that no claim may be made
  about deployed binaries beyond what was measured of the build actually running.
  MSI's live task was corrected by hand to 4 of 5 settings (restart-on-failure **missing**) as a stopgap;
  that hand-fix survives `upgrade` (which never touches the task definition) but a fresh `install` reverts it.
- **Why `Set-ScheduledTask` silently drops `RestartOnFailure`** — a mystery in one lane, documented at
  `install.cpp:501-502`: the CIM cmdlet path drops it; `/Create /XML` round-trips. Use the XML path.
- `msi` runs **ps-sshd on :2222**, sessions are **`nt authority\system`**, command shell is
  **PowerShell 5.1**, SFTP has **no jail** (documented policy, not an accident; cwd defaults to
  `C:\ProgramData\ps-sshd`). Native sshd is **Stopped/Disabled**; `sshd_config` and
  `administrators_authorized_keys` remain on disk. `$var` inside a `-Command` string can be eaten on that
  host — the dependable channel is upload a `.ps1` and run
  `powershell -NoProfile -ExecutionPolicy Bypass -File …`.
- ps-sshd exec sends the whole script as one `-EncodedCommand` UTF-16 base64 blob (`bridge.cpp:282-285`),
  so there is **no quoting/smuggling surface** — the `[Console]::OutputEncoding=…UTF8;` prefix seen in
  PowerShell parse errors is ps-sshd's own (`bridge.cpp:277-281`), not something the caller injected.
  SSH exit-status is **powershell.exe's process exit**; the wrapped command's real code travels in a
  sentinel that only control-mcp parses (`bridge.cpp:31-53`).
- Host store as last seen: `msi` 10.255.0.11 windows/development (port 2222), `X1` = this machine,
  `um780` 10.255.0.4 development, `r9` 10.255.0.6 **production**, `nuc` 10.255.0.9 linux/development,
  `n100` 10.255.0.5 windows/workstation, `x1-sshd` 127.0.0.1 (managed-rotation test host),
  `localhost`/`nonexistent` unset.
