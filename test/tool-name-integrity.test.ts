import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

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
  // --- adb_preset `preset` parameter values (documented in adb_preset) ---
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
  // --- action values of the win_firewall / win_defender / win_service tools
  // (enum members of those tools' `action` schema, not tool names) ---
  'add_allow_rule',
  'realtime_set',
  'remove_rule',
  'set_profile',
  'signature_update',
  // --- PowerOps internal phase names (tracked-cycle state machine) ---
  'waiting_down',
  'waiting_up',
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
    expect(names.has('power_status')).toBe(true);
    expect(names.has('adb_ui_tap')).toBe(true);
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
});