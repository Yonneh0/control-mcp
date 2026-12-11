// tool-contract.test.ts — the tool-registration contract: the name-integrity
// ratchet (registered surface vs README vs tracked src/ tokens — the tool-count
// ratchet lives here), the schema-exactness ratchet (#3 adjudication), and the
// d1e5866 mechanism pins (git pathspec scope, tsconfig exclusion, real-SDK
// duplicate registration, regex characterizations). Merged from
// tool-name-integrity / tool-schema-exactness / sentry-d1e5866-mechanisms;
// every case title preserved verbatim. The mechanisms file's duplicate
// REPO_ROOT constant is deduped (identical expression); its cases and comments
// are untouched.
import { describe, it, expect, vi, beforeEach, afterEach, beforeAll, afterAll } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';
import { adbAvailable, adbBinInfo, adbExec, dumpUi, inputTap, listDevices, listDir, nowPlaying, screencapPng } from '../src/transports/adb.js';

// The merged adb action tools dispatch into the adb transport; the dispatch
// smokes below call those tools with the transport mocked, so a rewired
// handler fails here instead of spawning adb in the test environment.
vi.mock('../src/transports/adb.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../src/transports/adb.js')>();
  return {
    ...actual,
    adbAvailable: vi.fn(async () => ({ available: true, version: 'mock-1.0' })),
    adbBinInfo: vi.fn(() => ({ bin: 'adb-mock', source: 'path', checked: ['adb-mock'] })),
    listDevices: vi.fn(async () => [{ serial: 'EMU', state: 'device' }]),
    inputTap: vi.fn(async () => undefined),
    dumpUi: vi.fn(async () => []),
    listDir: vi.fn(async () => []),
    screencapPng: vi.fn(async () => Buffer.from([0x89, 0x50, 0x4e, 0x47])),
    nowPlaying: vi.fn(async () => ({ active: false })),
    adbExec: vi.fn(async () => ({ code: 0, stdout: 'mock-stdout', stderr: '', missing: false })),
  };
});

// Tool-name integrity (cycle-2 F-3; widened cycle-4 A1). Three invariants:
//
//  1. Every snake_case token in TRACKED src/ is a registered tool or an
//     allowlisted identifier. This kills the whole bug class behind the
//     wake_status phantom: descriptions, result strings, DEFAULT_HINTS, and
//     thrown ControlError hints are all user-facing text, and text that names
//     a tool the server never registered sends callers into tool-not-found.
//  2. (Considered and REJECTED.) A camelCase / Title_Snake "phantom tool
//     name" scan. A regex prose-scan of this false-positives on legitimate
//     code identifiers — concretely, tool `adb_exec` collides with the helper
//     fn `adbExec` in src/transports/adb.ts, and the prose extractor itself
//     over-collects — and doing it soundly needs parser-grade string
//     extraction or an allowlist of collisions (the exemption-bloat FAILURE-A
//     rejects). The snake scan (1) + README scan (3) cover the phantom-tool
//     bug class cleanly; a casing-variant scan belongs only behind a real TS
//     parser, as separate work.
//  3. README.md carries no phantom tool names either (docs-vs-code is the
//     same bug class), every registered tool is mentioned there, and its
//     `## Tools (N)` heading equals the live registered count.
//
// SCOPE RULE (cycle-4 FAILURE A): the file set is `git ls-files -z --
// 'src/*.ts'` — ONE git pathspec whose wildcard spans `/`, so the scope is
// exactly the tracked .ts files under src/ at any depth. git's own ignore
// rules define the boundary, so the on-disk but IGNORED vendor tree
// (src/ps-sshd/vendor/** carries third-party .ts files) is never audited,
// and nobody maintains a vendor denylist. (Two pathspecs — `src` AND `*.ts`
// — would UNION, dragging in test/*.ts, vitest.config.ts and the 27 non-.ts
// ps-sshd sources; a single pathspec avoids that.) A fresh clone
// has no vendor/ at all; this scan behaves identically there, which is the
// asymmetry a filesystem-walking test got wrong. The guards below make a
// silently-empty scope impossible: the list must be non-empty and must
// contain a known anchor. If git is unavailable or the scope collapses, the
// test fails loudly — a ratchet that scans nothing is worse than no ratchet.

const REPO_ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..');
const README_PATH = join(REPO_ROOT, 'README.md');

function trackedTsFiles(): string[] {
  // Single pathspec `src/*.ts`: git's wildcard spans `/`, so this yields
  // exactly the tracked .ts files under src/ (any depth). Two pathspecs
  // (`src`, `*.ts`) would union and pull in test/ + non-.ts sources.
  const out = execFileSync('git', ['ls-files', '-z', '--', 'src/*.ts'], {
    cwd: REPO_ROOT,
    encoding: 'utf8',
  });
  const files = out.split('\0').filter((f) => f.length > 0);
  expect(files.length, 'git ls-files src -- *.ts returned nothing').toBeGreaterThan(0);
  expect(files.map((f) => f.replaceAll('\\', '/'))).toContain('src/tools/registry.ts');
  return files.map((f) => join(REPO_ROOT, f));
}

const ALLOWED_NON_TOOL_TOKENS = new Set<string>([
  // --- C / FFI type names (koffi struct descriptors, node stat fields) ---
  'int32_t',
  'intptr_t',
  'uint16_t',
  'uint32_t',
  'uint8_t',
  'uintptr_t',
  'st_mode',
  // --- node module specifiers ---
  'child_process',
  'string_decoder',
  // --- file / protocol / sentinel names ---
  'authorized_keys',
  'state_dir',
  'authz_path',
  'run_powershell_exec',
  'translate_shell_line',
  'load_authorized_hashes',
  // ps-sshd C++ function symbols cited by name in the src/keys/rotate.ts
  // docblock (the server-side auth path); not control-mcp tools:
  'cmd_serve',
  'cb_auth_pubkey',
  'resolve_config',
  'id_ai',
  'icmp_seq',
  'guarantee_accumulates',
  // --- adb_device `preset` parameter values (documented in adb_device) ---
  'brightness_down',
  'brightness_up',
  'camera_front',
  'camera_rear',
  'collapse_shade',
  'dpad_center',
  'dpad_down',
  'dpad_left',
  'dpad_right',
  'dpad_up',
  'forward_del',
  'media_fast_forward',
  'media_next',
  'media_pause',
  'media_play',
  'media_play_pause',
  'media_previous',
  'media_rewind',
  'media_stop',
  'notification_shade',
  'quick_settings',
  'volume_down',
  'volume_mute',
  'volume_up',
  'screen_brightness',
  'screen_brightness_mode',
  // --- adb parameter values / Android vocabulary (not tool names) ---
  'airplane_mode_on',
  'third_party',
  'u0_a0',
  'media_session',
  // --- README non-tool tokens (config-example / build / harness names) ---
  'id_ed25519', // ~/.ssh/id_ed25519 key-file convention in config examples
  'node_modules', // npm package dir named in the build commands
  'mcp_stdio_harness', // harness/mcp_stdio_harness.py dev-harness script
  // --- internal runChecked call labels (safety-gate toolName arg only) ---
  'admin_exec_probe',
  'file_exists_check',
  // --- action values of the `win` tool (enum members of its `action`
  // schema, not tool names; win_security / win_maintenance / win_events_query
  // merged into it in unit 3). The four status_* renames resolve the 4-way
  // `status` collision that the pre-merge win_firewall / win_defender /
  // win_update / win_service tools all had. ---
  'add_allow_rule',
  'realtime_set',
  'remove_rule',
  'set_profile',
  'signature_update',
  'status_defender',
  'status_firewall',
  'status_service',
  'status_update',
  // --- PowerOps internal phase names (tracked-cycle state machine) ---
  'waiting_down',
  'waiting_up',
  // --- merged adb action-tool discriminator values ---
  'current_app',
  'open_app',
  'open_url',
  'set_text',
]);

const SNAKE_RE = /[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g;

describe('tool-name integrity', () => {
  let names: Set<string>;
  let dir: string;
  let prevHostsPath: string | undefined;
  let dispose: (() => void) | undefined;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-names-'));
    prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    names = new Set();
    const fakeServer = {
      // Mirror the SDK: registering the same tool name twice throws
      // ("Tool <name> is already registered" - verified against
      // @modelcontextprotocol/sdk's mcp.js). A fake that accepted
      // duplicates would let a real double-registration sail through.
      registerTool: (name: string) => {
        if (names.has(name)) throw new Error(`Tool ${name} is already registered`);
        names.add(name);
      },
    };
    const sshStub = {
      exec: async () => {
        throw new Error('stub ssh must not be called by this test');
      },
    } as unknown as SshTransport;
    dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  });

  afterEach(() => {
    dispose?.();
    if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
    rmSync(dir, { recursive: true, force: true });
  });

  it('captures the registered tool surface from a real registerTools run', () => {
    // Sanity on the capture itself, not a count lock: consolidation will move
    // the number; presence of these anchors proves the capture is live.
    expect(names.has('exec')).toBe(true);
    expect(names.has('power')).toBe(true); // power absorbed wol_wake + power_status
    expect(names.has('adb_ui')).toBe(true); // adb_ui_tap merged into adb_ui
  });

  it('README "## Tools (N)" equals the live registered count', () => {
    const readme = readFileSync(README_PATH, 'utf8');
    const headings = readme.match(/^## Tools \((\d+)\)/gm) ?? [];
    // Exactly one heading: a stale duplicate must not be able to satisfy -
    // or drift from - the count while the live one goes unnoticed.
    expect(headings.length, 'README has exactly one "## Tools (N)" heading').toBe(1);
    const m = /## Tools \((\d+)\)/.exec(headings[0] ?? '');
    expect(m, 'the heading parses').not.toBeNull();
    expect(Number(m?.[1])).toBe(names.size);
  });

  it('every snake_case token in tracked src/ is a registered tool or an allowlisted identifier', () => {
    const unknown: string[] = [];
    for (const file of trackedTsFiles()) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(SNAKE_RE)) {
        const token = match[0];
        if (!names.has(token) && !ALLOWED_NON_TOOL_TOKENS.has(token)) {
          unknown.push(`${file.slice(REPO_ROOT.length + 1)}: ${token}`);
        }
      }
    }
    // Deduped, sorted: one line per (file, token) violation.
    expect([...new Set(unknown)].sort()).toEqual([]);
  });

  it('README.md names no phantom tools, and names every registered tool', () => {
    const readme = readFileSync(README_PATH, 'utf8');
    const phantoms: string[] = [];
    for (const match of readme.matchAll(SNAKE_RE)) {
      const token = match[0];
      if (!names.has(token) && !ALLOWED_NON_TOOL_TOKENS.has(token)) phantoms.push(token);
    }
    const missing = [...names].filter((n) => !readme.includes(n)).sort();
    expect({ phantomTokens: [...new Set(phantoms)].sort(), unmentionedTools: missing }).toEqual({
      phantomTokens: [],
      unmentionedTools: [],
    });
  });

  it('every registered tool name appears in README.md as a bounded token', () => {
    // Name coverage by construction: the snake_case phantom scans above cannot
    // see single-word tool names (`exec`, `shell`, `net`, `power`, `monitor`),
    // so this pins the registered -> documented direction for EVERY name with
    // identifier boundaries — `exec` is not "covered" by `admin_exec`.
    // Catches typos and any future merge that forgets the README entry. (The
    // retired `status` tool was exactly such a single-word name: these scans
    // could never prove its absence — the live census in the host-tools
    // characterization proves it instead.)
    const readme = readFileSync(README_PATH, 'utf8');
    const missing = [...names]
      .filter((n) => !new RegExp(`(^|[^\\w])${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^\\w]|$)`).test(readme))
      .sort();
    expect(missing, 'registered tool names missing from README.md (bounded match)').toEqual([]);
  });
});

// Ratchet for the #3 adjudication (cycle-8, option B): the honesty contract's
// hint guarantee covers toolError-built refusals; SDK-level schema violations
// surface as JSON-RPC InvalidParams and are OUT of that guarantee by design
// (see AGENTS.md / README "Honesty model"). The only way that boundary silently
// erodes is re-registering tools with a permissive schema ("just add a
// pre-parse"), which would trade the exact per-tool listings - how agents learn
// to call every tool - for hint coverage on arguments that were already
// invalid. This test pins the registration shape so that re-landing cannot
// happen quietly: every tool with arguments must register a raw shape whose
// top-level properties are non-empty and zod-typed. Expectations are derived
// from the live registry, never a hardcoded tool count.

type Server = Parameters<typeof registerTools>[0];

describe('tool schema registration exactness (#3 ratchet)', () => {
  let dir: string;
  let prevHostsPath: string | undefined;
  let dispose: (() => void) | undefined;
  const tools = new Map<string, { description: string; inputSchema: unknown; cb: unknown }>();

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-schema-'));
    prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    const fakeServer = {
      registerTool: (
        name: string,
        meta: { description: string; inputSchema?: unknown },
        cb: unknown,
      ) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const sshStub = {
      exec: async () => {
        throw new Error('stub ssh must not be called by this test');
      },
    } as unknown as SshTransport;
    dispose = registerTools(fakeServer as unknown as Server, null, sshStub);
  });

  afterAll(() => {
    dispose?.();
    if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
    rmSync(dir, { recursive: true, force: true });
  });

  it('registers a non-empty tool surface (nonzero guard: an emptied registry fails loudly)', () => {
    expect(tools.size).toBeGreaterThan(0);
  });

  it('every tool advertises a non-empty concrete schema — raw shape or zod object, never permissive (#3 + consolidation ruling)', () => {
    // The silent-regression class this kills: a tool whose LISTED schema is
    // empty or absent leaves the model guessing parameter names (measured: a
    // bare z.discriminatedUnion lists as {"type":"object","properties":{}}).
    // Both concrete forms pass: the raw shape (tools predating the action-tool
    // pattern) and the zod-object schema (merged action tools). The rejected
    // fingerprint is unchanged: record/loose/unknown/any/empty all fail here.
    let withSchema = 0;
    for (const [name, t] of tools) {
      if (t.inputSchema === undefined) continue; // noArgs tools: SDK skips validation entirely
      withSchema++;
      const schema = t.inputSchema as {
        safeParse?: unknown;
        _zod?: { def?: { type?: string; shape?: Record<string, unknown> } };
      };
      if (typeof schema.safeParse === 'function') {
        // zod-object form (merged action tools).
        expect(schema._zod?.def?.type, `${name}: zod inputSchema must be an object schema`).toBe('object');
        const shape = schema._zod?.def?.shape ?? {};
        const keys = Object.keys(shape);
        expect(keys.length, `${name}: empty zod object shape is the permissive fingerprint`).toBeGreaterThan(0);
        for (const k of keys) {
          const field = shape[k] as { safeParse?: unknown } | undefined;
          expect(field !== undefined && typeof field.safeParse === 'function', `${name}.${k}: field must be a zod schema`).toBe(true);
        }
      } else {
        // raw-shape form.
        const shape = t.inputSchema as Record<string, unknown>;
        const keys = Object.keys(shape);
        expect(keys.length, `${name}: empty top-level shape is the permissive fingerprint`).toBeGreaterThan(0);
        for (const k of keys) {
          const field = shape[k] as { safeParse?: unknown } | undefined;
          expect(field !== undefined && typeof field.safeParse === 'function', `${name}.${k}: field must be a zod schema`).toBe(true);
        }
      }
    }
    expect(
      withSchema,
      'at least one tool must carry a concrete schema, or this ratchet is vacuous',
    ).toBeGreaterThan(0);
  });

  // ---- merged action-tool contract (adb consolidation; binding for later domains) ----
  const shapeOf = (schema: unknown): Record<string, unknown> | undefined => {
    const s = schema as { safeParse?: unknown; _zod?: { def?: { type?: string; shape?: Record<string, unknown> } } };
    return typeof s.safeParse === 'function' ? s._zod?.def?.shape : (schema as Record<string, unknown>);
  };

  // Lead ruling: `description` is the operator-facing intent line and the
  // FIRST schema key of every tool. There is no longer an exemption: the one
  // case that needed it (host_remember's PERSISTED operator note colliding
  // with the intent line) resolved through nesting in the host merge — the
  // note became args.description on the `remember` member of `host_registry`
  // and maps to the SAME store field, so the on-disk record is unchanged and
  // the top-level description is free to be the intent line like everywhere
  // else. Bucket ratchet: descriptionFirst grows and pendingDescription
  // shrinks with every consolidation unit; exact counts so a NEW tool missing
  // the field fails here too. The third bucket (tools without a schema at all)
  // was RETIRED when its last member, arp_table, merged into net_local — the
  // identity is now two buckets; a schema-less tool reappearing fails loudly
  // below instead of resurrecting the dead bucket.
  it('every registered tool puts description first; bucket ratchet exact', () => {
    let descriptionFirst = 0;
    let pendingDescription = 0;
    for (const [name, t] of tools) {
      if (t.inputSchema === undefined) {
        expect.fail(
          `tool "${name}" registered without an inputSchema — the noSchema bucket was retired in the net merge; give it a schema or extend this ratchet deliberately`,
        );
      }
      const shape = shapeOf(t.inputSchema) ?? {};
      const keys = Object.keys(shape);
      if (keys[0] === 'description') {
        descriptionFirst++;
        continue;
      }
      // Any tool that DOES carry a description must carry it first; one
      // without is pending until its consolidation unit lands — and must
      // not smuggle a description in at a non-first position meanwhile.
      pendingDescription++;
      if ('description' in shape) {
        expect(keys[0], `${name}: description present but not first`).toBe('description');
      }
    }
    // 6 adb (adb_screen merged into adb_media — screencap/screenrecord are
    // now actions of it) + 2 file action tools (file_find, file_transfer)
    // + 5 stragglers (exec, admin_exec, file_write, file_patch, key_rotate)
    // + 1 win action tool (win — win_security and win_maintenance merged
    // into it) + 1 shell action tool (shell) + 1 rdp action tool (rdp_input)
    // + 1 monitor action tool (monitor) + 1 power action tool (power) + 2
    // host action tools (host_probe, host_registry) + 1 net action tool
    // (net). Ratchet UP as each merge unit lands.
    expect(descriptionFirst).toBe(21);
    // Not-yet-merged tools awaiting their unit's description field. The shell
    // merge removed 3 pending tools; the rdp merge removed 4 more; the monitor
    // merge removed 3 (monitor_start/monitor_stop/monitor_events — monitor_list
    // sat in the noSchema bucket, not here); the power merge removed 2 more
    // (the flat host_power and power_cycle schemas joined the merged `power`
    // tool, which carries description first); the host merge removed 3 more
    // (host_status and host_metrics joined host_probe, host_forget joined
    // host_registry — host_remember was the exempt one, host_list the noArgs
    // one); the net merge removed the last flat-schema straggler from this
    // bucket (cdp_discover joined net_local); the power+wol+status merge
    // removed 2 more (wol_wake and power_status joined power as the wake and
    // status actions); the net merge removed the last flat-schema straggler
    // (net_probe joined net as the probe action): 8 - 1 - 2 - 1 = 4. The win
    // merge removed win_events_query, the bucket's last flat schema (it joined
    // `win` as the events action; win_security and win_maintenance were
    // descriptionFirst tools all along): 4 - 1 = 3. The `status` retirement
    // removed it from this bucket too — its overview joined host_probe as the
    // overview action, and it was one of the bucket's flat schemas: 3 - 1 = 2.
    expect(pendingDescription).toBe(2);
    expect(descriptionFirst + pendingDescription).toBe(tools.size);
  });

  it('no action tool advertises more than 8 union branches (lead cap)', () => {
    let checked = 0;
    for (const [name, t] of tools) {
      if (t.inputSchema === undefined) continue;
      const shape = shapeOf(t.inputSchema);
      const args = shape?.args as { options?: unknown[]; _zod?: { def?: { options?: unknown[] } } } | undefined;
      const options = args?.options ?? args?._zod?.def?.options;
      if (!options) continue;
      checked++;
      expect(options.length, `${name}: union branch count`).toBeLessThanOrEqual(8);
    }
    expect(checked, 'no action tools registered — capture is broken').toBeGreaterThan(0);
  });

  it('state-changing actions refuse without an intent description; pure reads pass without one', () => {
    const parse = (name: string, args: unknown) =>
      (tools.get(name)!.inputSchema as {
        safeParse: (v: unknown) => { success: boolean; data?: unknown; error?: { issues: Array<{ path: Array<string | number>; message: string }> } };
      }).safeParse(args);
    // adb_device root: state-changing, refused without the description, naming the field.
    const noDesc = parse('adb_device', { args: { action: 'root', serial: 'EMU' } });
    expect(noDesc.success).toBe(false);
    expect(noDesc.error?.issues[0]?.path).toEqual(['description']);
    expect(parse('adb_device', { description: 'restarting adbd with root privileges', args: { action: 'root', serial: 'EMU' } }).success).toBe(true);
    // state/current_app share the root branch but are pure reads.
    expect(parse('adb_device', { args: { action: 'state', serial: 'EMU' } }).success).toBe(true);
    expect(parse('adb_device', { args: { action: 'current_app', serial: 'EMU' } }).success).toBe(true);
    // settings can write: state-changing, so the description is required.
    const settings = parse('adb_device', { args: { action: 'settings', serial: 'EMU', namespace: 'system', key: 'k' } });
    expect(settings.success).toBe(false);
    expect(settings.error?.issues[0]?.path).toEqual(['description']);
    // adb_files: push changes the device (required); ls/pull are not.
    expect(parse('adb_files', { args: { action: 'push', serial: 'EMU', localPath: 'C:/x', remotePath: '/sdcard/x' } }).success).toBe(false);
    expect(parse('adb_files', { description: 'copying the log to the device', args: { action: 'push', serial: 'EMU', localPath: 'C:/x', remotePath: '/sdcard/x' } }).success).toBe(true);
    expect(parse('adb_files', { args: { action: 'ls', serial: 'EMU', remotePath: '/sdcard' } }).success).toBe(true);
    expect(parse('adb_files', { args: { action: 'pull', serial: 'EMU', remotePath: '/sdcard/x', localPath: 'C:/y' } }).success).toBe(true);
    // file_transfer: both actions write files, so both require the description.
    expect(parse('file_transfer', { args: { action: 'upload', host: 'box', remotePath: '/x', localPath: 'C:/y' } }).success).toBe(false);
    expect(parse('file_transfer', { description: 'shipping a fixture to the target', args: { action: 'upload', host: 'box', remotePath: '/x', localPath: 'C:/y' } }).success).toBe(true);
    expect(parse('file_transfer', { args: { action: 'download', host: 'box', remotePath: '/x', localPath: 'C:/y' } }).success).toBe(false);
    // file_find: every action is a read — the description stays optional.
    expect(parse('file_find', { args: { action: 'list', host: 'box', path: '/x' } }).success).toBe(true);
    expect(parse('file_find', { args: { action: 'glob', host: 'box', pattern: '*.log' } }).success).toBe(true);
    expect(parse('file_find', { args: { action: 'search', host: 'box', regex: 'needle' } }).success).toBe(true);
    // `win` (merged win_security / win_maintenance / win_events_query) follows
    // the file_transfer pattern: read actions parse without a description,
    // state-changing actions require one (labelled intent before a
    // firewall/service/update mutation). The old bare `status` action is gone
    // — the 4-way collision is resolved by renames. events is a pure read and
    // needs no label (as the old flat win_events_query did not).
    expect(parse('win', { args: { action: 'status_firewall', host: 'box' } }).success).toBe(true);
    expect(parse('win', { args: { action: 'set_profile', host: 'box', name: 'Private', enabled: false } }).success).toBe(false);
    expect(parse('win', { description: 'quieting the private profile', args: { action: 'set_profile', host: 'box', name: 'Private', enabled: false } }).success).toBe(true);
    expect(parse('win', { args: { action: 'realtime_set', host: 'box', on: true } }).success).toBe(false);
    expect(parse('win', { args: { action: 'events', host: 'box' } }).success).toBe(true);
    expect(parse('win', { args: { action: 'status_service', host: 'box' } }).success).toBe(true);
    expect(parse('win', { args: { action: 'scan', host: 'box' } }).success).toBe(false);
    expect(parse('win', { description: 'kicking off a scan', args: { action: 'scan', host: 'box' } }).success).toBe(true);
    expect(parse('win', { args: { action: 'status', host: 'box' } }).success).toBe(false);
    // shell: one tool, four actions. open/run/close change state (a session is
    // created, commanded, or freed) so they require the intent label; list is
    // a pure read and parses without one.
    expect(parse('shell', { args: { action: 'open', host: 'box' } }).success).toBe(false);
    expect(parse('shell', { description: 'opening a session for follow-up commands', args: { action: 'open', host: 'box' } }).success).toBe(true);
    expect(parse('shell', { args: { action: 'run', id: 'sh-1', command: 'uptime' } }).success).toBe(false);
    expect(parse('shell', { description: 'checking uptime in the open session', args: { action: 'run', id: 'sh-1', command: 'uptime' } }).success).toBe(true);
    expect(parse('shell', { args: { action: 'list' } }).success).toBe(true);
    expect(parse('shell', { args: { action: 'close', id: 'sh-1' } }).success).toBe(false);
    expect(parse('shell', { description: 'freeing the session when done', args: { action: 'close', id: 'sh-1' } }).success).toBe(true);
    // rdp_input: all four actions write something (three inject input into a
    // live window; screenshot writes a PNG to the control machine), so all
    // four require the intent label.
    const shotNoDesc = parse('rdp_input', { args: { action: 'screenshot', host: 'box', outputPath: 'C:/x.png' } });
    expect(shotNoDesc.success).toBe(false);
    expect(shotNoDesc.error?.issues[0]?.path).toEqual(['description']);
    expect(parse('rdp_input', { description: 'capturing the desktop for the record', args: { action: 'screenshot', host: 'box', outputPath: 'C:/x.png' } }).success).toBe(true);
    expect(parse('rdp_input', { args: { action: 'click', host: 'box', x: 1, y: 2 } }).success).toBe(false);
    expect(parse('rdp_input', { description: 'clicking the OK button', args: { action: 'click', host: 'box', x: 1, y: 2 } }).success).toBe(true);
    expect(parse('rdp_input', { args: { action: 'key', host: 'box', key: 'ENTER' } }).success).toBe(false);
    expect(parse('rdp_input', { description: 'pressing enter in the dialog', args: { action: 'key', host: 'box', key: 'ENTER' } }).success).toBe(true);
    expect(parse('rdp_input', { args: { action: 'type', host: 'box', text: 'hi' } }).success).toBe(false);
    expect(parse('rdp_input', { description: 'typing the fixture text', args: { action: 'type', host: 'box', text: 'hi' } }).success).toBe(true);
    // monitor: start and stop mutate watch state (stop drops queued events),
    // so they carry the intent label. list is a pure read; events is the
    // operator's polling-loop drain — draining IS its documented purpose —
    // so both stay exempt (lead ruling, settled: a bounded queue exists to be
    // consumed, and a label on every poll buys noise, not safety).
    expect(parse('monitor', { args: { action: 'start', host: 'box' } }).success).toBe(false);
    expect(parse('monitor', { description: 'watching for the failing service', args: { action: 'start', host: 'box' } }).success).toBe(true);
    expect(parse('monitor', { args: { action: 'stop', host: 'box' } }).success).toBe(false);
    expect(parse('monitor', { description: 'stopping the watch now that the fix landed', args: { action: 'stop', host: 'box' } }).success).toBe(true);
    expect(parse('monitor', { args: { action: 'list' } }).success).toBe(true);
    expect(parse('monitor', { args: { action: 'events' } }).success).toBe(true);
    expect(parse('monitor', { args: { action: 'events', host: 'box' } }).success).toBe(true);
    // adb_media: control actions and the state read — optional band.
    expect(parse('adb_media', { args: { action: 'state', serial: 'EMU' } }).success).toBe(true);
    expect(parse('adb_media', { args: { action: 'play', serial: 'EMU' } }).success).toBe(true);
    // zod defaults still apply inside branches (direct-cb dispatch bypasses them).
    const media = parse('adb_media', { args: { action: 'state', serial: 'EMU' } });
    expect((media.data as { args: { timeoutMs: number } } | undefined)?.args.timeoutMs).toBe(15000);
    // unit 4: screencap/screenrecord joined adb_media — parameters absorbed
    // verbatim: outputPath required on both; the record bounds/defaults ride
    // with the action (durationMs 500..180000 default 5000, bitRateMbps
    // 1..60 default 4, timeoutMs 3000..240000 default 30000 — NOT tm15).
    expect(parse('adb_media', { args: { action: 'screencap', serial: 'EMU', outputPath: 'C:\\shot.png' } }).success).toBe(true);
    expect(parse('adb_media', { args: { action: 'screencap', serial: 'EMU' } }).success).toBe(false);
    expect(parse('adb_media', { args: { action: 'screenrecord', serial: 'EMU', outputPath: 'C:\\clip.mp4' } }).success).toBe(true);
    expect(parse('adb_media', { args: { action: 'screenrecord', serial: 'EMU', outputPath: 'C:\\clip.mp4', durationMs: 499 } }).success).toBe(false);
    expect(parse('adb_media', { args: { action: 'screenrecord', serial: 'EMU', outputPath: 'C:\\clip.mp4', durationMs: 180001 } }).success).toBe(false);
    expect(parse('adb_media', { args: { action: 'screenrecord', serial: 'EMU', outputPath: 'C:\\clip.mp4', bitRateMbps: 0 } }).success).toBe(false);
    expect(parse('adb_media', { args: { action: 'screenrecord', serial: 'EMU', outputPath: 'C:\\clip.mp4', bitRateMbps: 61 } }).success).toBe(false);
    const rec = parse('adb_media', { args: { action: 'screenrecord', serial: 'EMU', outputPath: 'C:\\clip.mp4' } });
    const recArgs = (rec.data as { args: { durationMs: number; bitRateMbps: number; timeoutMs: number } } | undefined)?.args;
    expect(recArgs?.durationMs).toBe(5000);
    expect(recArgs?.bitRateMbps).toBe(4);
    expect(recArgs?.timeoutMs).toBe(30000);
    // the intent line is capped at 200 characters.
    expect(parse('adb_device', { description: 'x'.repeat(201), args: { action: 'state', serial: 'EMU' } }).success).toBe(false);
  });

  it('merged adb tools dispatch to their transports with the arguments of the tools they absorbed', async () => {
    const call = async (name: string, args: Record<string, unknown>) => {
      const entry = tools.get(name);
      expect(entry, `${name} must be registered`).toBeTruthy();
      return (entry!.cb as (a: unknown) => Promise<{ content: Array<{ type: string; text?: string }>; structuredContent?: unknown }>)(args);
    };
    const textOf = (res: { content: Array<{ text?: string }> }) => String(res.content[0]?.text ?? '');

    // adb_device status (was adb_status): probes the CLI and lists devices.
    const status = await call('adb_device', { args: { action: 'status' } });
    expect(adbAvailable).toHaveBeenCalled();
    expect(textOf(status)).toContain('1 device(s)');

    // adb_input tap (was adb_tap): coordinates reach input tap.
    await call('adb_input', { args: { action: 'tap', serial: 'EMU', x: 5, y: 6, timeoutMs: 15000 } });
    expect(inputTap).toHaveBeenCalledWith('EMU', 5, 6, 15000);

    // adb_ui dump (was adb_ui_dump): hierarchy snapshot.
    const dump = await call('adb_ui', { args: { action: 'dump', serial: 'EMU', limit: 200, timeoutMs: 20000 } });
    expect(dumpUi).toHaveBeenCalledWith('EMU', 20000);
    expect(textOf(dump)).toContain('0 node(s)');

    // adb_files ls (was adb_ls): directory listing.
    await call('adb_files', { args: { action: 'ls', serial: 'EMU', remotePath: '/sdcard', timeoutMs: 15000 } });
    expect(listDir).toHaveBeenCalledWith('EMU', '/sdcard', 15000);

    // adb_media screencap (was adb_screencap, then adb_screen before the
    // unit-4 merge): PNG written to the absolute path.
    const shotDir = mkdtempSync(join(tmpdir(), 'ctl-adb-smoke-'));
    try {
      const out = join(shotDir, 'shot.png');
      const shot = await call('adb_media', { args: { action: 'screencap', serial: 'EMU', outputPath: out, timeoutMs: 15000 } });
      expect(screencapPng).toHaveBeenCalledWith('EMU', 15000);
      expect(readFileSync(out)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47]));
      expect(textOf(shot)).toContain('wrote 4 bytes');
    } finally {
      rmSync(shotDir, { recursive: true, force: true });
    }

    // adb_media state (was adb_media_state): now-playing read.
    const media = await call('adb_media', { args: { action: 'state', serial: 'EMU', timeoutMs: 15000 } });
    expect(nowPlaying).toHaveBeenCalledWith('EMU', 15000);
    expect(textOf(media)).toContain('no active media session');

    // adb_exec (standalone, description first): the command runs, and the
    // intent line must NOT leak into text or structuredContent (never echoed).
    const exec = await call('adb_exec', { description: 'reading the build fingerprint', serial: 'EMU', command: 'getprop ro.build.version.release', timeoutMs: 30000 });
    expect(adbExec).toHaveBeenCalledWith('EMU', 'getprop ro.build.version.release', 30000);
    expect(textOf(exec)).toContain('exit 0');
    expect(textOf(exec)).not.toContain('reading the build fingerprint');
    expect(JSON.stringify(exec.structuredContent ?? null)).not.toContain('reading the build fingerprint');
  });
});

// Sentry audit (cycle-5): adversarial verification of commit d1e5866's five
// mechanisms (tracked-file scope, ps-sshd binary resolution, tool-count
// guard, README phantom scan, tsconfig ps-sshd exclusion). What can be pinned
// with a measurement is pinned here; what cannot (behaviour of the suite's own
// internals) is characterized with local copies of the documented regexes and
// clearly named as characterization. Read-only: no git writes, no network,
// no processes beyond `git ls-files`.


// The d1e5866 mechanisms below are read-only against the repo (stated again at
// their header), so identical ls-files argument vectors yield identical output
// for the whole run. Memoizing them keeps every assertion intact while cutting
// ~5 git subprocess spawns per run. Keyed by the exact argv tail.
const gitLsCache = new Map<string, string[]>();
function gitLsFiles(args: string[]): string[] {
  const key = args.join('\0');
  const hit = gitLsCache.get(key);
  if (hit) return hit;
  const out = execFileSync('git', args, { cwd: REPO_ROOT, encoding: 'utf8' });
  const files = out.split('\0').filter((f) => f.length > 0).map((f) => f.replaceAll('\\', '/'));
  gitLsCache.set(key, files);
  return files;
}

describe('d1e5866 mechanism 1: tracked-file scope via a single git pathspec', () => {
  it("git ls-files -- 'src/*.ts' spans /, so nested files are in scope", () => {
    const files = gitLsFiles(['ls-files', '-z', '--', 'src/*.ts']);
    expect(files.length, 'tracked .ts scope must not be empty').toBeGreaterThan(0);
    // the wildcard spans '/': registry.ts lives two levels under src/
    expect(files).toContain('src/tools/registry.ts');
  });

  it('the git-ignored ps-sshd vendor tree is never in scope, and no ps-sshd .ts is tracked', () => {
    const files = gitLsFiles(['ls-files', '-z', '--', 'src/*.ts']);
    expect(files.filter((f) => f.startsWith('src/ps-sshd/'))).toEqual([]);
    expect(gitLsFiles(['ls-files', '-z', '--', 'src/ps-sshd/*.ts'])).toEqual([]);
  });

  it('every listed path parses as a plain path and is readable (quotePath default holds today)', () => {
    // core.quotePath is default-true here: a non-ASCII tracked path would come
    // back C-quoted ("src/...é...") and readFileSync would fail LOUDLY, never
    // silently. Measured: no such path exists today, so every entry reads.
    const files = gitLsFiles(['ls-files', '-z', '--', 'src/*.ts']);
    for (const f of files) {
      expect(f.startsWith('"'), `path came back quoted: ${f}`).toBe(false);
      readFileSync(join(REPO_ROOT, f)); // throws if unreadable — loud, never silent
    }
  });

  it('a two-pathspec form would UNION in test/ — the single pathspec is what keeps scope tight', () => {
    const single = gitLsFiles(['ls-files', '-z', '--', 'src/*.ts']);
    expect(single.some((f) => f.startsWith('test/'))).toBe(false);
    const union = execFileSync('git', ['ls-files', '--', 'src', '*.ts'], { cwd: REPO_ROOT, encoding: 'utf8' })
      .split('\n')
      .filter(Boolean);
    expect(union.some((f) => f.startsWith('test/')), 'two pathspecs union: test files leak in').toBe(true);
  });

  it('the scope-collapse guard trips on an empty result (loud failure, not a silent pass)', () => {
    // The integrity suite guards with non-empty + anchor. Simulating the
    // collapse with a pathspec that matches nothing proves git itself yields
    // empty (the guard's trigger condition) rather than something parseable.
    const nothing = gitLsFiles(['ls-files', '-z', '--', 'definitely/not/a/path/*.ts']);
    expect(nothing).toEqual([]);
  });
});

describe('d1e5866 mechanism 5: tsconfig ps-sshd exclusion cuts zero control-mcp sources', () => {
  it('tsconfig.json excludes src/ps-sshd and tsconfig.test.json extends it', () => {
    const main = readFileSync(join(REPO_ROOT, 'tsconfig.json'), 'utf8');
    const test = readFileSync(join(REPO_ROOT, 'tsconfig.test.json'), 'utf8');
    expect(main).toMatch(/"exclude"\s*:\s*\[[^\]]*"src\/ps-sshd"/);
    expect(test).toMatch(/"extends"\s*:\s*"\.\/tsconfig\.json"/);
    // The exclusion only hides the vendored, git-ignored .ts files; mechanism 1
    // measured zero tracked .ts under src/ps-sshd, so nothing of control-mcp's
    // own code falls out of the build program.
  });
});

describe('d1e5866 mechanism 3: the real SDK makes duplicate registration fatal — the fake does not', () => {
  it('McpServer.registerTool throws on a duplicate name', () => {
    // The integrity suite's count test captures names through a Set-based fake
    // registerTool, which silently dedupes. The real SDK throws, so a duplicate
    // registration bug would pass the fake and crash the live server at startup.
    // Measured against the installed SDK (1.32.2): mcp.js registerTool.
    const server = new McpServer({ name: 'sentry-dup-probe', version: '0.0.0' });
    server.registerTool('sentry_dup_probe', { description: 'first' }, async () => ({ content: [] }));
    expect(() => server.registerTool('sentry_dup_probe', { description: 'second' }, async () => ({ content: [] }))).toThrow(
      /already registered/,
    );
  });
});

describe('d1e5866 mechanism 3 (characterization): the heading regex reads the FIRST match only', () => {
  it('a second, divergent ## Tools (N) heading would not be caught', () => {
    // Local copy of the integrity suite's documented heading regex. A README
    // with two Tools headings of different counts passes the guard while
    // contradicting itself — the guard cannot see the second heading.
    const headingRe = /^## Tools \((\d+)\)/m;
    const synthetic = '## Tools (5)\n\nintro\n\n## Tools (7)\n';
    expect(headingRe.exec(synthetic)?.[1]).toBe('5');
  });
});

describe('d1e5866 mechanism 2 (characterization): existsSync cannot tell a binary from a directory', () => {
  it('a directory passes the candidate check — the suite then fails loudly at spawn, never vacuously green', () => {
    // The ps-sshd suites resolve candidates with existsSync, which is true for
    // directories. A PS_SSHD_EXE pointing at a directory therefore resolves,
    // the skip does not fire, and execFileSync/spawn fails in beforeAll with a
    // spawn error — loud, but the skip warning ("no ps-sshd binary found") is
    // NOT what the operator sees. Characterization only; no binary spawned.
    const dir = mkdtempSync(join(tmpdir(), 'sentry-dir-probe-'));
    try {
      expect(existsSync(dir)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('d1e5866 mechanism 4 (characterization): the phantom-token regex boundary behavior', () => {
  it('a trailing DIGIT does not let a phantom slip; a trailing uppercase char does (measured)', () => {
    // Local copy of the integrity suite's documented SNAKE_RE. The earlier
    // draft claimed 'host_probe2' slips past the trailing \b because 'e' and
    // '2' are both word chars. MEASURED: it does not — [a-z0-9]+ backtracks
    // over the digit and the final \b lands at end-of-string, so the phantom
    // IS matched (flagged, the safe direction for a scanner). The slip is
    // real only for a trailing char OUTSIDE [a-z0-9]: 'adb_execX' -> null,
    // because \b cannot sit between 'c' and 'X' and the regex cannot extend
    // past 'X'.
    const SNAKE_RE = /[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g;
    expect('host_probe2'.match(SNAKE_RE)).toEqual(['host_probe2']);
    expect('adb_execX'.match(SNAKE_RE)).toBeNull();
  });
  it('no leading \\b: a fragment inside a larger token still matches (over-flags)', () => {
    const SNAKE_RE = /[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g;
    // 'Adb_exec' yields the fragment 'db_exec', which is not a tool and would
    // be reported as a phantom — a false positive the scanner cannot avoid
    // without parser-grade extraction (the documented rejection, file header).
    expect([...('Adb_exec'.matchAll(SNAKE_RE))].map((m) => m[0])).toEqual(['db_exec']);
  });
});

// ps-sshd audit-event documentation ratchet (unit after b6cff11). The README's
// audit-event list was claimed "complete against a grep" twice — once in the
// tree, once in the 8a81bf4 commit message — and both times the claim was not
// backed by a mechanical grep: the list still lacked shell_request,
// subsystem_open and subsystem_open_failed. This ratchet IS that grep, run by
// the suite: every literal audit()/audit_append() event name in the ps-sshd
// C++ sources must be named in the ps-sshd README.
//
// Coverage, stated honestly:
//  - The 5 variable-derived names in cb_auth_pubkey (auth_probe_ok,
//    auth_probe_rejected, auth_success, auth_key_unknown,
//    auth_state_rejected) are assigned through `event = ...`, not literals, so
//    this ratchet CANNOT check them; they stay README-documented but unpinned.
//  - KNOWN WEAKNESS (accepted, written down): a name that appears ANYWHERE in
//    the README — prose elsewhere, not the event list — satisfies this. It
//    pins "documented somewhere in the operator-facing doc", not "documented
//    in the event list".
//  - The literal-name count is pinned at the bottom so the next reader can
//    tell whether coverage went up or down when the C++ side grows.

describe('ps-sshd audit-event documentation consistency', () => {
  it('every literal audit()/audit_append() event name appears in the ps-sshd README', () => {
    const srcDir = join(REPO_ROOT, 'src', 'ps-sshd', 'src');
    const readme = readFileSync(join(REPO_ROOT, 'src', 'ps-sshd', 'README.md'), 'utf8');
    // Same call shape the generator used (gen-audit-events.cjs): `audit(` or
    // `audit_append(` followed by receiver argument(s), then a quoted
    // lower_snake literal, within one call. Bounded so a far-away quoted
    // string cannot latch on; spans newlines so a wrapped call still matches.
    const callRe = /audit(?:_append)?\(\s*[^,)]{0,160}?,\s*"([a-z_]{2,})"/g;
    const found = new Map<string, string[]>();
    for (const f of readdirSync(srcDir).sort()) {
      if (!/\.(?:cpp|h)$/.test(f)) continue;
      const text = readFileSync(join(srcDir, f), 'utf8');
      for (const m of text.matchAll(callRe)) {
        const name = m[1];
        const line = text.slice(0, m.index).split('\n').length;
        if (!found.has(name)) found.set(name, []);
        found.get(name)!.push(`${f}:${line}`);
      }
    }
    // Non-empty + anchor guards (same discipline as trackedTsFiles): a scan
    // that finds nothing is a broken scanner, not a clean bill.
    expect(found.size, 'audit-event scan found nothing — scanner broken or call shape changed').toBeGreaterThan(0);
    expect(found.has('connection_established'), 'anchor event missing — scanner missed a known call site').toBe(true);
    const undocumented = [...found.entries()]
      .filter(([name]) => !readme.includes(name))
      .map(([name, sites]) => `${name} emitted at ${sites.join(', ')} but not named in src/ps-sshd/README.md`);
    expect(undocumented.sort()).toEqual([]);
    // Coverage ratchet: the literal-name count this test pins. A future audit
    // call moves this number; the edit must be deliberate, and the diff shows
    // coverage changing. (The 5 variable-derived names are NOT counted.)
    expect(found.size, 'literal audit-event count changed — update this ratchet deliberately').toBe(20);
  });
});
