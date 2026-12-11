// keys-lock-ownership.test.ts — integration tier: the S1/F1 rotate-lock
// ownership suite MOVED VERBATIM from test/keys.test.ts (same case titles,
// same assertions). The regression it pins is a two-process race — a real
// child process holds the lock file — so it must spawn a real process and
// cannot live in the fast inner loop; run with `pnpm test:integration`.
import { describe, it, expect, afterAll } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { LOCK_STALE_MS, acquireLock, releaseLock } from '../src/keys/rotate.js';

// S1/F1 regression (audit cycle 1): a late release by the ORIGINAL lock holder
// — after its lock was stolen as stale — must never delete the stealer's lock.
// Two-process shape: a real child process holds the lock file (its pid is in
// the content, as acquireLock writes it), the test forces the mtime stale and
// steals, then replays the original holder's late release with the child's
// token. Pre-fix, releaseLock() unlinked blind and the steal-kill succeeded.

const dirs: string[] = [];
const children: Array<ReturnType<typeof spawn>> = [];
afterAll(() => {
  for (const c of children) {
    try {
      c.kill();
    } catch {
      /* already gone */
    }
  }
  for (const d of dirs) {
    try {
      rmSync(d, { recursive: true, force: true });
    } catch {
      /* already gone */
    }
  }
});

function makeKeysDir(): string {
  const d = mkdtempSync(join(tmpdir(), 'cmcp-lock-'));
  dirs.push(d);
  return d;
}

describe('rotate.lock ownership (S1/F1)', () => {
  it('stale-steal + ORIGINAL holder late release keeps the stealer lock', async () => {
    const dir = makeKeysDir();
    const lockPath = join(dir, 'rotate.lock');
    // Child: takes the lock file with 'wx' (same protocol as acquireLock) and
    // stays alive as the visible holder until the test kills it.
    const childScript = join(dir, 'holder.cjs');
    writeFileSync(
      childScript,
      [
        "const fs = require('fs');",
        "const token = process.pid + '@' + new Date().toISOString() + '@childrand';",
        "fs.writeFileSync(process.argv[2], token + '\\n', { flag: 'wx' });",
        "console.log('READY ' + token);",
        'setInterval(() => {}, 1000);',
      ].join('\n'),
    );
    const child = spawn(process.execPath, [childScript, lockPath], {
      stdio: ['ignore', 'pipe', 'inherit'],
    });
    children.push(child);
    const childToken = await new Promise<string>((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('lock-holding child never became ready')), 10_000);
      child.stdout!.on('data', (d: Buffer) => {
        const m = /READY (\S+)/.exec(d.toString());
        if (m) {
          clearTimeout(t);
          resolve(m[1]);
        }
      });
      child.on('error', reject);
    });
    expect(existsSync(lockPath)).toBe(true);

    // A fresh lock cannot be stolen.
    expect(acquireLock(dir).acquired).toBe(false);

    // Force the holder's lock to look abandoned, then steal it (this process
    // plays the "second rotator" of the race).
    const stale = new Date(Date.now() - LOCK_STALE_MS - 60_000);
    utimesSync(lockPath, stale, stale);
    const steal = acquireLock(dir);
    expect(steal.acquired).toBe(true);
    expect(steal.stoleStale).toBe(true);
    // The token the stealer holds: from the API once S1 lands, else read from
    // the file — so the decisive assertion below runs (and fails) pre-fix too.
    const stealerToken = steal.token ?? readFileSync(lockPath, 'utf8').trim();
    expect(stealerToken).toBeTruthy();

    // THE FIX UNDER TEST: the original holder wakes up late and releases with
    // its own (now wrong) token — it must NOT delete the stealer's lock.
    // Pre-fix this is the steal-kill: releaseLock() unlinked blind.
    releaseLock(dir, childToken);
    expect(existsSync(lockPath)).toBe(true);
    expect(readFileSync(lockPath, 'utf8').trim()).toBe(stealerToken);

    // A bogus token is refused just as loudly.
    releaseLock(dir, 'not-my-token');
    expect(existsSync(lockPath)).toBe(true);

    // The stealer's own release works.
    releaseLock(dir, stealerToken);
    expect(existsSync(lockPath)).toBe(false);

    // Releasing when no lock exists is a no-op, not a throw.
    releaseLock(dir, stealerToken);
  });

  it('acquire/release happy path round-trips the token', () => {
    const dir = makeKeysDir();
    const a = acquireLock(dir);
    expect(a.acquired).toBe(true);
    expect(a.token).toBeTruthy();
    expect(existsSync(a.path)).toBe(true);
    releaseLock(dir, a.token!);
    expect(existsSync(a.path)).toBe(false);
  });
});