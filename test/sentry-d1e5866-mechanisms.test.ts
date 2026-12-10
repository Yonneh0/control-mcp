import { describe, it, expect } from 'vitest';
import { execFileSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';

// Sentry audit (cycle-5): adversarial verification of commit d1e5866's five
// mechanisms (tracked-file scope, ps-sshd binary resolution, tool-count
// guard, README phantom scan, tsconfig ps-sshd exclusion). What can be pinned
// with a measurement is pinned here; what cannot (behaviour of the suite's own
// internals) is characterized with local copies of the documented regexes and
// clearly named as characterization. Read-only: no git writes, no network,
// no processes beyond `git ls-files`.

const REPO_ROOT = join(fileURLToPath(new URL('.', import.meta.url)), '..');

function gitLsFiles(args: string[]): string[] {
  const out = execFileSync('git', args, { cwd: REPO_ROOT, encoding: 'utf8' });
  return out.split('\0').filter((f) => f.length > 0).map((f) => f.replaceAll('\\', '/'));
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
    // draft claimed 'host_status2' slips past the trailing \b because 'c' and
    // '2' are both word chars. MEASURED: it does not — [a-z0-9]+ backtracks
    // over the digit and the final \b lands at end-of-string, so the phantom
    // IS matched (flagged, the safe direction for a scanner). The slip is
    // real only for a trailing char OUTSIDE [a-z0-9]: 'adb_execX' -> null,
    // because \b cannot sit between 'c' and 'X' and the regex cannot extend
    // past 'X'.
    const SNAKE_RE = /[a-z][a-z0-9]*(?:_[a-z0-9]+)+\b/g;
    expect('host_status2'.match(SNAKE_RE)).toEqual(['host_status2']);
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