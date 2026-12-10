// Regression test for the F-T12-1 fix: an invalid .NET regex passed to the
// Windows file_search builder must surface as a hard failure (exit 2, the
// shape the registry maps to REMOTE_ERROR — same as Linux grep's bad-ERE
// exit 2), never as a confident "0 match(es)". Before the fix, Select-String's
// binding-time ArgumentException was terminating despite -ErrorAction
// SilentlyContinue (measured exit 1, empty stdout) and the registry's success
// path reported zero matches for a pattern that never ran.
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { buildSearchCommand } from '../src/transports/fileops.js';

function runEmitted(pattern: string, root: string): { status: number; stdout: string; stderr: string } {
  const cmd = buildSearchCommand('windows', { root, pattern, maxResults: 10 });
  const parts = cmd.split(/\s+/);
  const r = spawnSync(parts[0], parts.slice(1), { encoding: 'utf8', timeout: 30000 });
  return { status: r.status ?? -1, stdout: r.stdout ?? '', stderr: r.stderr ?? '' };
}

describe('file_search Windows regex validation (F-T12-1)', () => {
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
});
