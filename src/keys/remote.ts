// Remote authorized_keys operations, executed THROUGH an injected exec abstraction.
//
// This module never touches a socket or shell itself: every operation is one
// PowerShell script handed to RemoteExec.exec(). Production binds the real
// control-mcp exec pipeline (ssh exec channel -> ps-sshd run_powershell_exec);
// tests bind a fake in-memory executor. Nothing here mutates the live service
// state by itself; the caller decides when a command is allowed to run.
//
// Transport hygiene (verified against ps-sshd src/bridge.cpp run_powershell_exec):
//   * The exec path runs `powershell.exe -NoProfile -NonInteractive
//     -ExecutionPolicy Bypass -EncodedCommand <base64>`; the command string is
//     delivered verbatim as a PowerShell script — there is NO outer shell
//     quoting layer and translate_shell_line is NOT involved (that is the
//     interactive shell path only). stdin is closed at spawn, so scripts must
//     never read from stdin.
//   * ps-sshd prefixes the script with $ProgressPreference='SilentlyContinue'
//     and forces [Console]::OutputEncoding/InputEncoding to UTF-8, so stdout
//     arrives as clean UTF-8 (no CLIXML wrapper noise for Write-Output).
//   * Still, EVERY dynamic string (key line, blob, path) crosses the wire only
//     as base64 decoded with [Convert]::FromBase64String + UTF-8 — no quoting
//     hazard can exist, whatever the value contains. Blob values are validated
//     client-side before encoding (defence in depth).
//   * Completion sentinel: every script ends by printing exactly one line
//     `AUTHZ_RESULT <json>`. Its presence (not the exit code alone) proves the
//     script ran to its reporting point; a missing marker is a transport
//     failure and throws.
//
// Op semantics and settled decisions:
//   * Matching is BLOB-ONLY. The base64 wire blob (authorized_keys column 2)
//     is the authoritative key identity; the comment column is advisory and
//     may be edited or absent. removeExact() therefore matches on the blob
//     alone — a `note` argument is accepted for the AUDIT TRAIL ONLY (returned
//     in the record, logged locally, never transmitted, never part of any
//     match). Two lines with the same blob but different comments are the same
//     key and both are removed.
//   * Writes go through a same-directory temp file + `Move-Item -Force`
//     (atomic replace on the same volume, NTFS), then a read-back verify.
//     Non-matching lines are never rewritten by hand: the whole file content
//     is rebuilt from the parsed lines, so untouched lines survive verbatim
//     (line counts before/after are reported).
//   * Refusals are explicit, never silent: a missing/unreadable remote file
//     or a zero-match removal returns status 'refused' with a reason and
//     touches nothing. This module never creates the file from scratch.
//   * TOCTOU, stated honestly: check-then-append happens inside ONE
//     server-side script, which shrinks the race to the script's own runtime
//     but cannot close it — true atomicity would need a lock file or a
//     rename-swap protocol the exec channel cannot provide. A concurrent
//     external writer that appends between our read and our Move-Item has its
//     line replaced by OURS (we rewrite the file from our snapshot). The
//     rotation design accepts this because control-mcp is the only intended
//     writer of these lines; the window is documented, not denied.
//   * Encoding notes: files are read as UTF-8 (a UTF-8 BOM, if present, is
//     stripped by ReadAllText and NOT restored on rewrite — harmless to ssh,
//     disclosed here rather than silently changed). Newline style is detected
//     per file (any CRLF present wins, else LF) and preserved on rewrite,
//     including the trailing-newline state. CR-only (old Mac) line endings
//     are not supported and would collapse into one line.
import { Buffer } from 'node:buffer';

export interface RemoteExecResult {
  exit: number | null;
  stdout: string;
  stderr: string;
}

/** The ONE dependency of this module: run one PowerShell command, get all three fields back. */
export interface RemoteExec {
  exec(command: string): Promise<RemoteExecResult>;
}

export type KeyOpName = 'read' | 'append' | 'remove';
export type KeyOpStatus = 'ok' | 'refused' | 'error';

/** Structured audit record every op returns (the audit trail's unit). */
export interface KeyOpRecord {
  op: KeyOpName;
  path: string;
  status: KeyOpStatus;
  /** Line count of the file as read before the op (0 when the file is missing). */
  linesBefore: number;
  /** Line count after the op (equal to linesBefore for refusals and no-op appends). */
  linesAfter: number;
  /**
   * append: how many lines ALREADY carrying the target blob existed before the
   *   op (0 = this call appended it; 1 = already present, idempotent no-op).
   * remove: how many lines were removed (always >= 1 on 'ok'; a 0-match is a
   *   refusal, never a write).
   * read: 0 (not applicable).
   */
  matched: number;
  /** True when a post-write read-back byte-compared equal to the intended content. */
  verified: boolean;
  /**
   * Exit code the remote PowerShell script ended with (T3.3, lead suggestion #3).
   * The sentinel's presence — not this code — decides success; 0 = clean,
   * 1 = the script's own catch branch ran (status 'error'), null = unknown.
   */
  exit: number | null;
  reason?: string;
  /** Advisory, local-only note (e.g. the caller's comment text); never matched on, never sent. */
  note?: string;
}

export interface ReadLinesResult {
  lines: string[];
  record: KeyOpRecord;
}

/** Prefix of the completion sentinel line; its JSON payload follows on the same line. */
export const AUTHZ_RESULT_PREFIX = 'AUTHZ_RESULT ';

const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;
const PUBLINE_RE = /^[A-Za-z0-9][A-Za-z0-9-]* [A-Za-z0-9+/]+={0,2}(\s|$)/;
/** authorized_keys line -> column-2 blob regex (PS and TS spell the same pattern). */
const LINE_BLOB_PS = String.raw`^\s*\S+\s+(\S+)`;

/** Column-2 blob of an authorized_keys line, or null when the line has no blob column. */
export function blobOfAuthorizedLine(line: string): string | null {
  const m = new RegExp(LINE_BLOB_PS).exec(line);
  return m ? m[1] : null;
}

function b64(text: string): string {
  return Buffer.from(text, 'utf8').toString('base64');
}

// ---- PowerShell script construction ----------------------------------------
// Everything dynamic enters only through FromBase64String('<b64>') literals;
// the rest is fixed, quote-safe text. Single line (semicolon-joined) so it
// survives any transport that flattens newlines, and free of PS backtick
// escapes (character codes via [char]13/[char]10, booleans as plain $true/$false).

const PS_MISSING =
  "$res=@{status='refused';reason='file-missing';linesBefore=0;linesAfter=0;matched=0;verified=$false}";

/** Split $raw into content lines + trailing-newline flag into $lines/$trail; also resolves $nl. */
const PS_SPLIT =
  "$raw=[IO.File]::ReadAllText($p); " +
  "$lines= if($raw -eq ''){ @() } else { $raw -split $rx }; " +
  "$trail=$raw.EndsWith($lf); " +
  "$nl= if($raw.Contains($crlf)){ $crlf } else { $lf }; " +
  "if($trail -and $lines.Count -gt 1){ $lines=$lines[0..($lines.Count-2)] }; ";

/** Write $new to $p via temp+Move-Item -Force inside try/catch/finally; $ver = read-back equal. */
function psWriter(withFallback: string): string {
  return (
    "$t=$p+'.ctl-'+[Guid]::NewGuid().ToString('N'); " +
    "try{ " +
    "[IO.File]::WriteAllText($t,$new,(New-Object Text.UTF8Encoding($false))); " +
    "Move-Item -LiteralPath $t -Destination $p -Force; " +
    "$rb=[IO.File]::ReadAllText($p); " +
    "$ver=($rb -ceq $new); " +
    "}catch{ $ver=$false; " + withFallback + " }finally{ " +
    "if(Test-Path -LiteralPath $t){ Remove-Item -LiteralPath $t -Force } }; "
  );
}

/**
 * Build the one-shot PowerShell script for an op. payloadB64/base64(pathB64)
 * are already-encoded dynamic values; export for tests that audit the wire
 * format. Kept deterministic: same inputs -> byte-identical script.
 */
export function buildCommand(op: KeyOpName, payloadB64: string, pathB64: string): string {
  const pre =
    "$ErrorActionPreference='Stop'; try { " +
    `$op='${op}'; ` +
    `$pl=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${payloadB64}')); ` +
    `$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${pathB64}')); ` +
    "$crlf=[string][char]13+[string][char]10; $lf=[string][char]10; $rx=$crlf+'|'+$lf; ";

  let body: string;
  if (op === 'read') {
    body =
      "if(Test-Path -LiteralPath $p -PathType Leaf){ " +
      PS_SPLIT +
      "$res=@{status='ok';reason='';linesBefore=$lines.Count;linesAfter=$lines.Count;matched=0;verified=$true;lines=@($lines)} " +
      "}else{ $res=@{status='refused';reason='file-missing';linesBefore=0;linesAfter=0;matched=0;verified=$false;lines=@()} }; ";
  } else if (op === 'append') {
    body =
      `$tm=[regex]::Match($pl,'${LINE_BLOB_PS}'); ` +
      "if(-not $tm.Success){ $res=@{status='error';reason='malformed-public-line';linesBefore=0;linesAfter=0;matched=0;verified=$false} } " +
      "elseif(-not (Test-Path -LiteralPath $p -PathType Leaf)){ " + PS_MISSING + " } " +
      "else{ " +
      PS_SPLIT +
      "$tb=$tm.Groups[1].Value; $found=0; " +
      `foreach($l in @($lines)){ $m=[regex]::Match($l,'${LINE_BLOB_PS}'); if($m.Success -and $m.Groups[1].Value -ceq $tb){ $found++ } } ` +
      "if($found -gt 0){ $res=@{status='ok';reason='';linesBefore=@($lines).Count;linesAfter=@($lines).Count;matched=$found;verified=$true} } " +
      "else{ " +
      "$add=$pl.Trim([char]13,[char]10); " +
      "$new=(@(@($lines)+@($add)) -join $nl); " +
      "if($trail){ $new=$new+$nl }; " +
      psWriter("$res=@{status='error';reason=('write-failed: '+$_.Exception.Message);linesBefore=@($lines).Count;linesAfter=@($lines).Count;matched=0;verified=$false}") +
      "if($ver){ $res=@{status='ok';reason='';linesBefore=@($lines).Count;linesAfter=@($lines).Count+1;matched=0;verified=$true} } " +
      "} }; ";
  } else {
    // remove: payload ($pl) IS the target blob; matching is blob-only by design.
    body =
      "if(-not (Test-Path -LiteralPath $p -PathType Leaf)){ " + PS_MISSING + " } " +
      "else{ " +
      PS_SPLIT +
      "$keep=@(); $rem=0; " +
      `foreach($l in @($lines)){ $m=[regex]::Match($l,'${LINE_BLOB_PS}'); if($m.Success -and $m.Groups[1].Value -ceq $pl){ $rem++ } else { $keep+=$l } } ` +
      "if($rem -eq 0){ $res=@{status='refused';reason='no-match';linesBefore=@($lines).Count;linesAfter=@($lines).Count;matched=0;verified=$false} } " +
      "else{ " +
      "$new=($keep -join $nl); " +
      "if($trail -and $keep.Count -gt 0){ $new=$new+$nl }; " +
      psWriter("$res=@{status='error';reason=('write-failed: '+$_.Exception.Message);linesBefore=@($lines).Count;linesAfter=@($lines).Count;matched=0;verified=$false}") +
      "if($ver){ $res=@{status='ok';reason='';linesBefore=@($lines).Count;linesAfter=$keep.Count;matched=$rem;verified=$true} } " +
      "} }; ";
  }

  return (
    pre +
    body +
    "Write-Output ('AUTHZ_RESULT '+(ConvertTo-Json -Compress -Depth 4 $res)); exit 0 " +
    "}catch{ Write-Output ('AUTHZ_RESULT '+(ConvertTo-Json -Compress -Depth 4 " +
    "@{status='error';reason=((([string]$_) -replace '[\\r\\n]+',' '));linesBefore=0;linesAfter=0;matched=0;verified=$false})); exit 1 }"
  );
}

/** Parse the last AUTHZ_RESULT line's JSON payload, or null when absent/malformed. */
function parseResultLine(stdout: string): Record<string, unknown> | null {
  let last: string | null = null;
  for (const line of stdout.split(/\r?\n/)) {
    if (line.startsWith(AUTHZ_RESULT_PREFIX)) last = line.slice(AUTHZ_RESULT_PREFIX.length);
  }
  if (last === null) return null;
  try {
    const parsed = JSON.parse(last) as unknown;
    return parsed !== null && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

function str(v: unknown, fallback = ''): string {
  return typeof v === 'string' ? v : fallback;
}
function num(v: unknown): number {
  return typeof v === 'number' && Number.isFinite(v) ? v : 0;
}

export class RemoteAuthorizedKeys {
  constructor(
    private readonly exec: RemoteExec,
    /** Absolute remote path of the authorized_keys file (never created by this module). */
    readonly path: string,
  ) {}

  private async execAndParse(op: KeyOpName, payload: string): Promise<{ parsed: Record<string, unknown>; exit: number | null }> {
    const command = buildCommand(op, b64(payload), b64(this.path));
    const res = await this.exec.exec(command);
    const parsed = parseResultLine(res.stdout);
    if (!parsed) {
      throw new Error(
        `remote authorized_keys op "${op}": no ${AUTHZ_RESULT_PREFIX.trim()} marker in output ` +
          `(exit ${res.exit ?? 'null'}; stderr ${res.stderr.slice(0, 200) || '<empty>'})`,
      );
    }
    return { parsed, exit: res.exit };
  }

  private static toRecord(
    op: KeyOpName,
    path: string,
    parsed: Record<string, unknown>,
    exit: number | null,
    note?: string,
  ): KeyOpRecord {
    const status = str(parsed.status);
    if (status !== 'ok' && status !== 'refused' && status !== 'error') {
      throw new Error(`remote authorized_keys op "${op}": PS reported unknown status "${status}"`);
    }
    return {
      op,
      path,
      status,
      linesBefore: num(parsed.linesBefore),
      linesAfter: num(parsed.linesAfter),
      matched: num(parsed.matched),
      verified: parsed.verified === true,
      exit,
      ...(str(parsed.reason) ? { reason: str(parsed.reason) } : {}),
      ...(note !== undefined ? { note } : {}),
    };
  }

  /** Fetch the file and return its lines in order (CRLF-tolerant). Refuses when the file is missing. */
  async readLines(): Promise<ReadLinesResult> {
    const { parsed, exit } = await this.execAndParse('read', '');
    const record = RemoteAuthorizedKeys.toRecord('read', this.path, parsed, exit);
    if (record.status !== 'ok') return { lines: [], record };
    if (!Array.isArray(parsed.lines)) {
      throw new Error('remote authorized_keys op "read": PS result carried no lines array');
    }
    const lines = parsed.lines.map((l) => (typeof l === 'string' ? l : String(l)));
    return { lines, record };
  }

  /**
   * Append a public key line unless a line with the same blob already exists
   * (idempotent on blob match). One server-side script does check+append;
   * the residual race window is documented in the module header. A missing
   * file is a refusal — this never creates authorized_keys from scratch.
   */
  async appendIfAbsent(pubLine: string): Promise<KeyOpRecord> {
    const line = pubLine.trim();
    if (!PUBLINE_RE.test(line)) {
      throw new Error('appendIfAbsent: pubLine must be "<key-type> <base64-blob>" (optionally followed by a comment)');
    }
    const { parsed, exit } = await this.execAndParse('append', line);
    return RemoteAuthorizedKeys.toRecord('append', this.path, parsed, exit);
  }

  /**
   * Delete every line whose blob equals pubBlob (blob is the authoritative
   * identity; see module header). `note` is advisory audit metadata only —
   * never sent, never matched. Refuses (no write) on zero matches or a
   * missing file, so a bad blob can never wipe the file.
   */
  async removeExact(pubBlob: string, note?: string): Promise<KeyOpRecord> {
    if (!B64_RE.test(pubBlob)) {
      throw new Error('removeExact: pubBlob must be a base64 wire blob ([A-Za-z0-9+/] with optional = padding)');
    }
    const { parsed, exit } = await this.execAndParse('remove', pubBlob);
    return RemoteAuthorizedKeys.toRecord('remove', this.path, parsed, exit, note);
  }
}