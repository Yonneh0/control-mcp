import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

// Tool-name integrity (cycle-2 F-3): every snake_case token anywhere in src/
// must be either a REGISTERED tool name or an entry in the allowlist below,
// with its reason. This kills the whole bug class behind the wake_status
// phantom: descriptions, result strings, DEFAULT_HINTS, and thrown ControlError
// hints are all part of src/, and a user-facing string that names a tool the
// server never registered sends callers straight into a tool-not-found error.
// The registered-name set is captured from a real registerTools() run against
// a fake server, so it cannot drift from the actual tool surface.

const SRC_DIR = join(fileURLToPath(new URL('.', import.meta.url)), '..', 'src');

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
  // --- file / protocol / sentinel names ---
  'authorized_keys',
  'state_dir',
  'authz_path',
  'run_powershell_exec',
  'translate_shell_line',
  'load_authorized_hashes',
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

function srcFiles(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...srcFiles(full));
    else if (entry.name.endsWith('.ts')) out.push(full);
  }
  return out;
}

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
      registerTool: (name: string) => {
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

  it('every snake_case token in src/ is a registered tool or an allowlisted identifier', () => {
    const unknown: string[] = [];
    for (const file of srcFiles(SRC_DIR)) {
      const text = readFileSync(file, 'utf8');
      for (const match of text.matchAll(/[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g)) {
        const token = match[0];
        if (!names.has(token) && !ALLOWED_NON_TOOL_TOKENS.has(token)) {
          unknown.push(`${file.slice(SRC_DIR.length + 1)}: ${token}`);
        }
      }
    }
    // Deduped, sorted: one line per (file, token) violation.
    expect([...new Set(unknown)].sort()).toEqual([]);
  });
});