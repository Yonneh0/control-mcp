// fileops-regex-validation.test.ts — integration tier: the F-T12-1 Windows
// regex-validation suite MOVED VERBATIM from test/fileops.test.ts (same case
// titles, same assertions). Every case here spawns a real PowerShell process
// (the emitted search command, plus the server-wrapped nested shape), so it
// cannot live in the fast inner loop; run with `pnpm test:integration`.
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSearchCommand } from '../src/transports/fileops.js';

// Regression test for the F-T12-1 fix: an invalid .NET regex passed to the
// Windows file_find search builder must surface as a hard failure (exit 2, the
// shape the registry maps to REMOTE_ERROR — same as Linux grep's bad-ERE
// exit 2), never as a confident "0 match(es)". Before the fix, Select-String's
// binding-time ArgumentException was terminating despite -ErrorAction
// SilentlyContinue (measured exit 1, empty stdout) and the registry's success
// path reported zero matches for a pattern that never ran.

function runEmitted(pattern: string, root: string): { status: number; stdout: string; stderr: string } {
  const cmd = buildSearchCommand('windows', { root, pattern, maxResults: 10 });
  const parts = cmd.split(/\s+/);
  const r = spawnSync(parts[0], parts.slice(1), { encoding: 'utf8', timeout: 30000 });
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

// Production shape: ps-sshd wraps every command in its own
// `powershell -NoProfile -NonInteractive -EncodedCommand <b64>` (bridge.cpp
// run_powershell_exec), so the emitted command runs NESTED inside one more
// powershell. Measured (T13): a nested powershell exiting non-zero makes the
// OUTER wrapper exit 1 regardless of the inner code (inner 2 -> outer 1, and
// `cmd /c exit 3` -> 1), which is why the registry detects guarded failures by
// their stderr markers. These rows pin that measured shape.
function runViaServerWrap(pattern: string, root: string): { status: number; stdout: string; stderr: string } {
  const inner = buildSearchCommand('windows', { root, pattern, maxResults: 10 });
  const serverScript = `$ProgressPreference='SilentlyContinue'; ${inner}`;
  const b64 = Buffer.from(serverScript, 'utf16le').toString('base64');
  const r = spawnSync('powershell', ['-NoProfile', '-NonInteractive', '-EncodedCommand', b64], { encoding: 'utf8', timeout: 30000 });
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

describe('file_find search Windows regex validation (F-T12-1)', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 't13-regex-'));
  fs.writeFileSync(path.join(dir, 'a.txt'), 'needle here\n', 'utf8');

  it('invalid regex "(" fails with exit 2 and a clear stderr message', () => {
    const r = runEmitted('(', dir);
    expect(r.status).toBe(2);
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain('invalid regex pattern');
  });

  it('invalid regex "[" (unterminated class) fails with exit 2', () => {
    const r = runEmitted('[', dir);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('invalid regex pattern');
  });

  it('an invalid pattern containing a single quote still fails safely (psq escaping)', () => {
    const r = runEmitted("it's(", dir);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain('invalid regex pattern');
  });

  it('a valid regex still matches (no false refusal)', () => {
    const r = runEmitted('needle', dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('a.txt:1:needle here');
  });

  it('a valid regex with no match is a true zero, exit 0', () => {
    const r = runEmitted('zzz-no-such-text', dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toBe('');
  });

  // --- production (server-wrapped) shape -------------------------------------

  it('server-wrapped invalid regex: outer exits 1 (crush measured) but stderr carries the marker the registry detects', () => {
    const r = runViaServerWrap('(', dir);
    expect(r.status).toBe(1); // nested-wrap crush: inner exit 2 -> outer 1 (measured T13)
    expect(r.stdout).toBe('');
    expect(r.stderr).toContain('invalid regex pattern'); // <- the registry's detection carrier
  });

  it('server-wrapped invalid regex "[" likewise', () => {
    const r = runViaServerWrap('[', dir);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain('invalid regex pattern');
  });

  it('server-wrapped valid regex still matches, exit 0', () => {
    const r = runViaServerWrap('needle', dir);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain('a.txt:1:needle here');
  });
});