import { describe, it, expect, beforeEach } from 'vitest';
import {
  AUTHZ_RESULT_PREFIX,
  RemoteAuthorizedKeys,
  blobOfAuthorizedLine,
  buildCommand,
  type RemoteExec,
  type RemoteExecResult,
} from '../src/keys/remote.js';

// --- fake executor: independent in-memory implementation of the file contract ---
// It parses the generated command the way a real transport would deliver it
// (verbatim script text), pulls the base64 payloads, and applies the SAME
// semantics the PowerShell script implements (blob-only matching, refuse on
// missing file / zero matches, temp+replace writes). The module under test is
// still exercised for real: command building, payload encoding, sentinel
// parsing, record construction, refusal plumbing.

const BLOB_A = 'AAAAC3NzaC1lZDI1NTE5AAAAIC+6WyyiRbYS71NQHRn3bKsF3QycpiKlgQuUbSKtWA7C';
const BLOB_B = 'AAAAC3NzaC1lZDI1NTE5AAAAIBbbBBBBbbbbBBBBbbbbBBBBbbbbBBBBbbbbBBBB';
const BLOB_C = 'AAAAC3NzaC1lZDI1NTE5AAAAICCCccccccccccccccccccccccccccccccccccccc';
const LINE_A = `ssh-ed25519 ${BLOB_A} ps-sshd@X1`;
const LINE_B = `ssh-ed25519 ${BLOB_B} other-comment`;
const LINE_C = `ssh-ed25519 ${BLOB_C} brand-new-key`;
const LINE_A2 = `ssh-ed25519 ${BLOB_A} same-blob-different-comment`;

interface FakeResult {
  exit: number;
  body: Record<string, unknown>;
}

class FakeRemote implements RemoteExec {
  files = new Map<string, string>();
  /** Count of actual file-content writes (Move-Item equivalents). */
  writes = 0;
  calls: string[] = [];
  /** When set, the next exec returns this instead of running (transport fault). */
  fault: RemoteExecResult | null = null;

  async exec(command: string): Promise<RemoteExecResult> {
    this.calls.push(command);
    if (this.fault) {
      const f = this.fault;
      this.fault = null;
      return f;
    }
    const op = /\$op='(\w+)'/.exec(command)?.[1];
    const payloads = [...command.matchAll(/FromBase64String\('([^']*)'\)/g)].map((m) =>
      Buffer.from(m[1], 'base64').toString('utf8'),
    );
    if (!op || payloads.length !== 2) throw new Error(`fake: unparseable command (op=${op}, payloads=${payloads.length})`);
    const [payload, path] = payloads;
    const result = this.apply(op, payload, path);
    return { exit: result.exit, stdout: `${AUTHZ_RESULT_PREFIX}${JSON.stringify(result.body)}\n`, stderr: '' };
  }

  private split(raw: string): { lines: string[]; trail: boolean } {
    if (raw === '') return { lines: [], trail: false };
    const lines = raw.split(/\r\n|\n/);
    const trail = raw.endsWith('\n');
    if (trail && lines.length > 1) lines.splice(lines.length - 1, 1);
    return { lines, trail };
  }

  private apply(op: string, payload: string, path: string): FakeResult {
    const raw = this.files.get(path);
    const refused = (reason: string, before = 0, after = 0): FakeResult => ({
      exit: 0,
      body: { status: 'refused', reason, linesBefore: before, linesAfter: after, matched: 0, verified: false },
    });
    if (raw === undefined) return refused('file-missing');
    const { lines, trail } = this.split(raw);
    const nl = raw.includes('\r\n') ? '\r\n' : '\n';

    if (op === 'read') {
      return {
        exit: 0,
        body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: 0, verified: true, lines },
      };
    }
    if (op === 'append') {
      const m = /^\s*\S+\s+(\S+)/.exec(payload);
      if (!m) {
        return {
          exit: 0,
          body: { status: 'error', reason: 'malformed-public-line', linesBefore: 0, linesAfter: 0, matched: 0, verified: false },
        };
      }
      const blob = m[1];
      const found = lines.filter((l) => /^\s*\S+\s+(\S+)/.exec(l)?.[1] === blob).length;
      if (found > 0) {
        return {
          exit: 0,
          body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length, matched: found, verified: true },
        };
      }
      const add = payload.replace(/^[\r\n]+|[\r\n]+$/g, '');
      const next = [...lines, add].join(nl) + (trail ? nl : '');
      this.files.set(path, next);
      this.writes++;
      return {
        exit: 0,
        body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: lines.length + 1, matched: 0, verified: true },
      };
    }
    if (op === 'remove') {
      const keep: string[] = [];
      let rem = 0;
      for (const l of lines) {
        if (/^\s*\S+\s+(\S+)/.exec(l)?.[1] === payload) rem++;
        else keep.push(l);
      }
      if (rem === 0) return refused('no-match', lines.length, lines.length);
      const next = keep.join(nl) + (trail && keep.length > 0 ? nl : '');
      this.files.set(path, next);
      this.writes++;
      return {
        exit: 0,
        body: { status: 'ok', reason: '', linesBefore: lines.length, linesAfter: keep.length, matched: rem, verified: true },
      };
    }
    throw new Error(`fake: unknown op ${op}`);
  }
}

describe('RemoteAuthorizedKeys (fake exec)', () => {
  const PATH = 'C:\\fake\\authorized_keys';
  let fake: FakeRemote;
  let keys: RemoteAuthorizedKeys;

  beforeEach(() => {
    fake = new FakeRemote();
    fake.files.set(PATH, `${LINE_A}\r\n${LINE_B}\r\n`);
    keys = new RemoteAuthorizedKeys(fake, PATH);
  });

  it('readLines returns lines in order and tolerates CRLF', async () => {
    const { lines, record } = await keys.readLines();
    expect(lines).toEqual([LINE_A, LINE_B]);
    expect(record.status).toBe('ok');
    expect(record.linesBefore).toBe(2);
    expect(record.matched).toBe(0);
    expect(record.verified).toBe(true);
    expect(record.exit).toBe(0);
  });

  it('readLines refuses (and returns nothing) when the file is missing', async () => {
    const missing = new RemoteAuthorizedKeys(fake, 'C:\\fake\\nope');
    const { lines, record } = await missing.readLines();
    expect(lines).toEqual([]);
    expect(record.status).toBe('refused');
    expect(record.reason).toBe('file-missing');
  });

  it('appendIfAbsent appends once, then is idempotent on blob match', async () => {
    const before = fake.files.get(PATH);
    const r1 = await keys.appendIfAbsent(LINE_C);
    expect(r1).toMatchObject({ status: 'ok', matched: 0, linesBefore: 2, linesAfter: 3, verified: true });
    const afterFirst = fake.files.get(PATH);
    expect(afterFirst).toBe(`${before}${LINE_C}\r\n`);
    expect(fake.writes).toBe(1);

    const r2 = await keys.appendIfAbsent(LINE_C);
    expect(r2).toMatchObject({ status: 'ok', matched: 1, linesBefore: 3, linesAfter: 3 });
    expect(fake.files.get(PATH)).toBe(afterFirst); // second call wrote nothing
    expect(fake.writes).toBe(1);
  });

  it('appendIfAbsent is idempotent across comments: same blob + new comment adds nothing', async () => {
    // LINE_A2 shares BLOB_A with the existing LINE_A — blob is the identity,
    // so this must report the existing line (matched=1) and write nothing.
    const before = fake.files.get(PATH);
    const r = await keys.appendIfAbsent(LINE_A2);
    expect(r).toMatchObject({ status: 'ok', matched: 1, linesBefore: 2, linesAfter: 2 });
    expect(fake.files.get(PATH)).toBe(before);
    expect(fake.writes).toBe(0);
  });

  it('appendIfAbsent REFUSES to create a missing file from scratch', async () => {
    const missing = new RemoteAuthorizedKeys(fake, 'C:\\fake\\nope');
    const r = await missing.appendIfAbsent(LINE_A);
    expect(r).toMatchObject({ status: 'refused', reason: 'file-missing', verified: false });
    expect(fake.writes).toBe(0);
    expect(fake.files.has('C:\\fake\\nope')).toBe(false);
  });

  it('appendIfAbsent rejects a malformed pubLine BEFORE any exec', async () => {
    await expect(keys.appendIfAbsent('not-a-key-line')).rejects.toThrow(/<key-type> <base64-blob>/);
    await expect(keys.appendIfAbsent('ssh-ed25519 !!!not-b64!!!')).rejects.toThrow();
    expect(fake.calls).toHaveLength(0);
  });

  it('removeExact removes only the blob-matching line, byte-preserving the rest', async () => {
    const r = await keys.removeExact(BLOB_A, 'advisory note: rotation k002');
    expect(r).toMatchObject({ status: 'ok', matched: 1, linesBefore: 2, linesAfter: 1, verified: true });
    expect(r.note).toBe('advisory note: rotation k002'); // note is local-only metadata
    expect(fake.files.get(PATH)).toBe(`${LINE_B}\r\n`);
  });

  it('removeExact treats same blob + different comment as the SAME key (blob is authority)', async () => {
    fake.files.set(PATH, `${LINE_A}\r\n${LINE_A2}\r\n${LINE_B}\r\n`);
    const r = await keys.removeExact(BLOB_A);
    expect(r).toMatchObject({ status: 'ok', matched: 2, linesAfter: 1 });
    expect(fake.files.get(PATH)).toBe(`${LINE_B}\r\n`);
  });

  it('removeExact keeps a near-miss (same comment, different blob)', async () => {
    fake.files.set(PATH, `ssh-ed25519 ${BLOB_A} shared-comment\r\nssh-ed25519 ${BLOB_B} shared-comment\r\n`);
    const r = await keys.removeExact(BLOB_A);
    expect(r).toMatchObject({ status: 'ok', matched: 1, linesAfter: 1 });
    expect(fake.files.get(PATH)).toBe(`ssh-ed25519 ${BLOB_B} shared-comment\r\n`);
  });

  it('removeExact REFUSES a zero-match removal instead of wiping the file', async () => {
    const before = fake.files.get(PATH);
    const r = await keys.removeExact('AAAAC3NzaC1lZDI1NTE5AAAAINEVENTUALLYNOTPRESENT000000000000');
    expect(r).toMatchObject({ status: 'refused', reason: 'no-match', linesBefore: 2, linesAfter: 2, matched: 0, verified: false });
    expect(fake.files.get(PATH)).toBe(before);
    expect(fake.writes).toBe(0);
  });

  it('removeExact refuses when the remote file is missing', async () => {
    const missing = new RemoteAuthorizedKeys(fake, 'C:\\fake\\nope');
    const r = await missing.removeExact(BLOB_A);
    expect(r).toMatchObject({ status: 'refused', reason: 'file-missing' });
  });

  it('removeExact rejects a non-base64 blob BEFORE any exec', async () => {
    await expect(keys.removeExact('not base64; rm -rf /')).rejects.toThrow(/base64/);
    expect(fake.calls).toHaveLength(0);
  });

  it('surfaces a PS-reported error status as a record, not a throw', async () => {
    // Simulate the malformed-public-line branch without going through validation
    // by answering the next call with an error payload directly.
    fake.fault = { exit: 1, stdout: `${AUTHZ_RESULT_PREFIX}${JSON.stringify({ status: 'error', reason: 'write-failed: disk on fire', linesBefore: 2, linesAfter: 2, matched: 0, verified: false })}\n`, stderr: '' };
    const r = await keys.appendIfAbsent(LINE_A);
    expect(r).toMatchObject({ status: 'error', reason: 'write-failed: disk on fire', verified: false });
    expect(r.exit).toBe(1); // T3.3: the record carries the PS exit code
  });

  it('throws when the sentinel marker is missing (transport failure)', async () => {
    fake.fault = { exit: 1, stdout: 'windows power shell rendered something else entirely\n', stderr: 'boom' };
    await expect(keys.readLines()).rejects.toThrow(/no AUTHZ_RESULT marker/);
  });

  it('throws when the sentinel payload is not valid JSON', async () => {
    fake.fault = { exit: 0, stdout: `${AUTHZ_RESULT_PREFIX}not json{{{\n`, stderr: '' };
    await expect(keys.readLines()).rejects.toThrow(/no AUTHZ_RESULT marker/);
  });
});

describe('command wire hygiene', () => {
  const nastyComment = "it's a \"test\" with `backticks` and $dollar and\nnewline";
  const line = `ssh-ed25519 ${BLOB_A} ${nastyComment}`;
  const path = 'C:\\Users\\Some One\\authorized_keys';

  it('carries every dynamic string only as base64', () => {
    const cmd = buildCommand('append', Buffer.from(line, 'utf8').toString('base64'), Buffer.from(path, 'utf8').toString('base64'));
    expect(cmd).not.toContain("it's");
    expect(cmd).not.toContain('Some One');
    expect(cmd).not.toContain(BLOB_A); // even the blob travels encoded, not inline
    const literals = [...cmd.matchAll(/FromBase64String\('([^']*)'\)/g)].map((m) => m[1]);
    expect(literals).toHaveLength(2);
    expect(Buffer.from(literals[0], 'base64').toString('utf8')).toBe(line);
    expect(Buffer.from(literals[1], 'base64').toString('utf8')).toBe(path);
  });

  it('never emits a PS backtick escape and stays single-line', () => {
    const cmd = buildCommand('remove', Buffer.from(BLOB_A, 'utf8').toString('base64'), Buffer.from(path, 'utf8').toString('base64'));
    expect(cmd).not.toContain('`');
    expect(cmd).not.toContain('\n');
    expect(cmd.startsWith("$ErrorActionPreference='Stop'; try {")).toBe(true);
    expect(cmd).toContain('$op=\'remove\';');
    expect(cmd.trimEnd().endsWith('exit 1 }')).toBe(true);
  });

  it('tags every op with its name for self-identifying commands', () => {
    for (const op of ['read', 'append', 'remove'] as const) {
      const cmd = buildCommand(op, '', '');
      expect(cmd).toContain(`$op='${op}';`);
      expect(cmd).toContain(AUTHZ_RESULT_PREFIX.trim());
    }
  });
});

describe('blobOfAuthorizedLine', () => {
  it('extracts column 2 and rejects garbage', () => {
    expect(blobOfAuthorizedLine(LINE_A)).toBe(BLOB_A);
    expect(blobOfAuthorizedLine(`  ssh-ed25519 ${BLOB_A}   spaced  comment `)).toBe(BLOB_A);
    expect(blobOfAuthorizedLine('garbage')).toBeNull();
    expect(blobOfAuthorizedLine('')).toBeNull();
  });
});