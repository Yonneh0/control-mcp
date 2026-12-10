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

Captured at `HEAD = ee1574f` (pushed). Baseline gates at that commit: `tsc -p tsconfig.json` 0;
`tsc --noEmit -p tsconfig.test.json` 0; vitest **60 files / 1153 passed / 2 skipped** (~41 s; the two
skips are pre-existing `ssh-shell` cases). Registered tools: **67**, pinned by `README.md`
"## Tools (67)" and `test/tool-name-integrity.test.ts`.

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
| **STORE-1r** | `src/hosts/store.ts` `upsert` merge (~:299-319) | The silent cross-entry merge is gone (STORE-2 guard), but an **address change on an existing entry leaves address-derived facts behind**: `mac`, `hostname`, `lanIp` are kept on omission by design ("do not clobber with undefined"), and nothing can detect that a *different machine* now owns the name. Actionable shape: when `patch.address` differs from `base.address`, drop or visibly flag the address-derived facts instead of carrying them silently. `seedFromConfig` seeds the same way. Design judgement, not a clean bug — argue it either way, but do not leave it implicit. |
| **MON-3** | `src/tools/registry.ts` `monitor_events` per-host branch (~:1953-1956) | Unwatched now refuses (MON-1) and `monitor_list` shows `primed`, but the **per-host empty drain** still prints `no new events from X since the last drain` with no `primed` in text or `structuredContent` — a watched-but-**unprimed** host (no usable baseline yet) reads as "quiet". Include the primed state on that path. |
| **PS-SSHD-2** | `authz.cpp` tokenizer (~:36-52) + malformed-line path (~:88) | **Options are parsed but never enforced** — that part is a *documented ruling* (`README.md:124-127`, "treat the file as a plain trust list"), do not re-report it. The undocumented residual: quotes are handled only at **token start**, so `command="echo hello" ssh-ed25519 AAAA…` tokenises as `command="echo` + `ssh-ed25519"`, no key type is found, and **the whole line is silently skipped with no log** — a key that never authorises and never says why. The space-free form (`command="foo" ssh-ed25519 …`) parses and its restriction is simply ignored, so the two shapes behave oppositely. Fix: warn at load with a **count** of unparsed non-comment lines; handle quoted regions after `=`; document it. | [READ] token walk deterministic. |
| **PS-SSHD-3** | `server.cpp:339`, `:1909`, all `audit_sftp_op` sites | `audit_append` returns `bool` and **every call site ignores it**: disk-full or ACL failure stops the audit trail silently while the server keeps serving. Rotation fail-open is already ruled acceptable; a wholly missing trail is not. Fix: one-time stderr warning on first failure (mirror the `rotation_warned` static-bool pattern in `audit.cpp`), never fail the session for it. | [READ] |
| **PS-SSHD-4** | `server.cpp:1915-1916` → `:1943-1945` | `ssh_new()` failure takes a bare `break` and falls through to **`return 0`** — server no longer accepting, no message, no audit, clean exit. OOM-only, hence Low, but it is the "error reported as success" class. | [READ] |
| **PS-SSHD-5** | `install.cpp:612`, `:328-335`, `:569` | `install`'s exit code does not mean "installed and listening": it returns 0 when the 40×200 ms listening probe never succeeded (text does say "NOT YET"); the non-admin `runas` relaunch returns 0 immediately with the real install detached (invisible failure); and there is **no pre-creation port bind**, so an occupied port still creates the task. Pre-create try-bind is clearly right; **exit-code semantics are a judgement call** — the operator's scripts and control-mcp read exit 0, so propose the contract before changing it. | [READ] |
| **PS-SSHD-doc** | `DESIGN.md:192-197` | Still documents the **removed** bare-flag task creation (`/SC ONSTART /RU SYSTEM /RL HIGHEST /TR …`) while the code registers via `/Create /XML`. Stale docs create wrong mental models — this one framed an entire question in cycle 8. Also: `README.md:131-144` omits the SFTP operation events, and a distinct `auth_state_unreadable` event would stop a missing/unreadable state `authorized_keys` being forensically identical to an unknown key (`server.cpp:310`). | [READ] verified by the lead. |
| **D3** | `safety.ts` Windows branch | `-like` case/semantics divergence vs the POSIX branch. Deliberately divergent and documented; follow-up only if a real mismatch is demonstrated. |
| **F1 / F3** | `safety.ts` | `kill -name sshd` named-arg over-breadth; and the fail-safe over-refusal (a program at a path whose args merely begin with a sink verb). Both documented, fail-safe by design. Close only on real operator need. |
| **WIN_PATH** | `safety.ts` | Drive-root handling in the optional `WIN_PATH` prefix. Documented residual. |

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
  CLI consumer of an address is the guarded `net_probe` ping. Config seeds that collide are skipped and
  reported instead of bricking startup. `save()` uses a pid+time-unique tmp path.
- **MON-1** (`ee1574f`) — `monitor_events` refuses for an unwatched host, stating that an empty drain is
  not "no events"; `listWatched()` reports `primed`. Residual → MON-3.
- **MON-2** (`ee1574f`) — sink-policy text no longer claims records "can never be emitted twice":
  identifier dedup (Windows `RecordId`, journald `__CURSOR__`) vs a **capped** content-hash fallback, with
  both failure directions stated (re-emission after eviction; suppression of a new line matching a
  remembered one).
- **SENTRY-1** (`ee1574f`) — the `getConnection` race now has a **deterministic** test
  (`test/ssh-getconn-race.test.ts`: temp `CONTROL_MCP_KEYS_DIR`, fresh-key registry → skipped-young, no
  network, `Client.prototype.connect` spy; two concurrent first-connects → identical rejection object,
  one `connect`). Non-vacuity proven by temporarily reverting the fix → RED → restoring → GREEN. This
  **retires** the earlier claim that no deterministic test was possible.
- **SDK-boundary scope** (`ee1574f`) — measured: `validateToolInput` (`@modelcontextprotocol/sdk` 1.32.2,
  `dist/esm/server/mcp.js:216-235`) throws `McpError(InvalidParams)` → JSON-RPC **-32602** carrying the
  zod message; not result-shaped. The hint guarantee covers `toolError`-built refusals (100% of
  in-process paths); schema violations are outside it **by design**; tools without an `inputSchema` skip
  validation entirely (`mcp.js:221-223`). `test/tool-schema-exactness.test.ts` fails any permissive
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
- **`monitor_*` merge and `file_glob`+`file_list` merge** — declined on payload-coherence grounds
  (different result shapes, not different verbs). Tool count 67, down from 69.
- **D2 diagnosis chain** — the corruption hypothesis was **MEASURED FALSE**. Do not resurrect it.
- **Gate indirection** — the self-sever gate matches the **command string**; a launcher (`powershell
  -File …`, `bash /tmp/x.sh`) shows it only the launcher, and `file_upload`/`file_write`/`file_patch` can
  place a script body without ever passing the gate. Documented in `AGENTS.md`; we do **not** attempt to
  parse script bodies. A clean gate result is never approval of what a script does inside.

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

## Environment facts a fresh lane will need

- **Deployed ps-sshd binaries predate the source.** Both `msi` and `X1` run a build from **before** the
  XML task-registration fix, so operator measurements of those boxes (`PT72H`, `DisallowStartIfOnBatteries
  =True`, `StopIfGoingOnBatteries=True`, `StartWhenAvailable=False`, `RestartCount=0`, and `cd /` being
  accepted) describe **pre-fix behaviour**, not `HEAD`. HEAD registers the task with `/Create /XML`
  (`install.cpp:508-556`: `ExecutionTimeLimit=PT0S`, battery flags false, `StartWhenAvailable=true`,
  `RestartOnFailure Interval=PT1M Count=999`, BootTrigger, `S-1-5-18`/HighestAvailable). Behaviour that
  differs between deployed and `HEAD` includes bare `/` at REALPATH, which HEAD **rejects**. **Redeploy
  needs the operator's build** — there is no C++ toolchain in this environment, so do not attempt it.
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
