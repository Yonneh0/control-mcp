import { readFileSync, statSync } from 'node:fs';
import { connect as netConnect, type Socket } from 'node:net';
import { StringDecoder } from 'node:string_decoder';
import { Client, type ClientChannel, type ConnectConfig, type SFTPWrapper } from 'ssh2';
import { ControlError, type ErrCode } from '../errors.js';
import type { ResolvedHost } from '../hosts/store.js';
import { expandPath, readPasswordFromEnv, requirePrivateKey } from '../config/secrets.js';
import { isRotationManaged } from '../keys/state.js';
import { createSshAdapters, psSshdAuthKeysPath, rotateIfNeeded } from '../keys/rotate.js';
import { cutAtCodepointBoundary } from './utf8.js';

export interface ExecResult {
  stdout: string;
  stderr: string;
  code: number | null;
  signal: string | null;
  truncated: boolean;
  timedOut: boolean;
  /** True when the connection/channel died BEFORE an exit status was observed:
   *  stdout/stderr hold whatever arrived, code/signal are null, and the remote
   *  process state is UNKNOWN (it may still be running). Distinct from
   *  timedOut — no deadline was reached; the transport itself failed. */
  connectionLost?: boolean;
  durationMs: number;
}

export interface ShellSession {
  id: string;
  host: string;
  address: string;
  user: string;
  /** The remote shell family, from ResolvedHost.os — selects the POSIX vs cmd.exe
   *  sentinel so a completed command's marker is actually observable. cmd.exe is
   *  the Windows OpenSSH default shell and cannot run printf/$?/{ … ; }. */
  os: ResolvedHost['os'];
  createdAt: number;
  lastUsedAt: number;
  cwd: string | null;
  channel: ClientChannel;
  buffer: string;
  pending: Array<{ marker: string; resolve: (v: string) => void; reject: (e: Error) => void; timer: NodeJS.Timeout }>;
  closed: boolean;
  /** Incremented per command so every command gets a unique sentinel. That is
   *  what lets a session recover after a timeout: a late marker from an earlier,
   *  unfinished command can never be mistaken for the next command's. */
  cmdSeq: number;
  /** Set when a command timed out. The next shell run first interrupts the stuck
   *  foreground job (Ctrl-C) and resynchronises to a clean prompt, discarding
   *  stale output; cwd/env are preserved, so the session is reused rather than
   *  discarded. Cleared once a clean prompt is confirmed. */
  needsResync?: boolean;
  /** True when the shell buffer was head-dropped over the capture cap. */
  droppedFromBuffer?: boolean;
}

export interface TransferProgress {
  bytes: number;
  total: number;
}

// Cap-pairing note (cycle-2 INFO-2): the ps-sshd server caps each exec stream
// at 16 MiB (kExecStreamCapBytes, bridge.cpp) and appends a visible marker
// when it does. While this cap stays BELOW the server's, that marker never
// reaches the parsers here — and any truncation at this level is disclosed.
// If this cap is ever raised above the server's, the parsers
// (parseGrepOutput/parseFindOutput/parseWinGlobOutput/parseWinSearchOutput)
// would not recognize the server's marker and could silently under-report.
// Check BOTH caps when touching either one.
const MAX_OUTPUT_BYTES = 2 * 1024 * 1024;
// In-band completion sentinel for shell sessions: after every command the shell
// prints a marker line carrying the exit code, and the reader resolves only on
// that line. The marker is UNIQUE PER COMMAND (session id + an incrementing
// command sequence), not per session — that is what lets a session recover after
// a command times out: a stale marker from the earlier, unfinished command can
// never be mistaken for the next command's, so the shell is reused (keeping its
// cwd and environment) instead of being discarded.
const RESYNC_SETTLE_MS = 200; // let the line editor settle after Ctrl-C
const RESYNC_TIMEOUT_MS = 4000; // cap for the resync probe itself

// The marker for command <seq> in <sessionId>, sanitised to regex- and
// shell-safe characters (letters/digits/underscore).
export function sentinelFor(sessionId: string, seq: number): string {
  const s = sessionId.replace(/[^a-zA-Z0-9_-]/g, '');
  return `CTL_MCP_${s}_${seq}_END`;
}

// SSH-1: outer deadline for the channel/shell/sftp open callback. The
// client-death guards inside exec() only attach from INSIDE the open
// callback, so a server that accepts TCP but never acks the open (wedged
// sshd, post-establishment NAT blackhole) would leave the caller pending
// forever. Same bound as the connect readyTimeout in openConnectionInner.
const CHANNEL_OPEN_TIMEOUT_MS = 15000;

/**
 * SSH-1: run one open op (exec/shell/sftp) under an OUTER deadline plus
 * client-death guards covering the open callback itself (see
 * CHANNEL_OPEN_TIMEOUT_MS). Every exit is classified as a PRE-SPAWN
 * transport failure — no remote process was ever started — and explicitly
 * never a mid-command connection loss:
 *   - deadline expiry -> ControlError TIMEOUT, client destroyed;
 *   - client error/close inside the window -> ControlError HOST_UNREACHABLE;
 *   - the open callback's own error keeps the existing mapAuthError mapping.
 * Exported for tests: the deadline/death paths are driven with fake clients
 * and an injected short timeout. Error paths pass `undefined as T` — then()
 * branches on err first, and val is meaningless when err is set (the single
 * cast is confined to fail()).
 */
export function openChannel<T>(
  client: Client,
  // cb accepts `Error | null | undefined`: ssh2's own callbacks pass
  // `undefined` for "no error", and the widened parameter keeps this cb
  // assignable to ssh2's ClientCallback/ClientSFTPCallback types while the
  // settle/then side keeps the stricter `Error | null` convention.
  open: (cb: (err: Error | null | undefined, val: T) => void) => void,
  then: (err: Error | null, val: T) => void,
  timeoutMs: number = CHANNEL_OPEN_TIMEOUT_MS,
): void {
  let done = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const settle = (err: Error | null, val: T): void => {
    if (done) return;
    done = true;
    if (timer !== undefined) clearTimeout(timer);
    client.removeListener('error', onError);
    client.removeListener('close', onClose);
    then(err, val);
  };
  const fail = (err: Error): void => settle(err, undefined as T);
  function onError(e?: Error): void {
    fail(
      new ControlError(
        'HOST_UNREACHABLE',
        `SSH connection died while the channel was opening${e?.message ? ` (${e.message})` : ''}, before any remote process was started — this is a pre-spawn transport failure, not a mid-command connection loss`,
        { phase: 'channel-open' },
        'Retry the call; the host or its sshd stopped answering mid-handshake. Check the host is up and sshd is running (host_status gives a per-interface verdict).',
      ),
    );
  }
  function onClose(): void {
    fail(
      new ControlError(
        'HOST_UNREACHABLE',
        'SSH connection closed while the channel was opening, before any remote process was started — this is a pre-spawn transport failure, not a mid-command connection loss',
        { phase: 'channel-open' },
        'Retry the call; the host or its sshd stopped answering mid-handshake. Check the host is up and sshd is running (host_status gives a per-interface verdict).',
      ),
    );
  }
  timer = setTimeout(() => {
    if (done) return;
    try {
      client.destroy();
    } catch {
      /* already dead — the deadline stands either way */
    }
    fail(
      new ControlError(
        'TIMEOUT',
        `SSH channel open timed out after ${timeoutMs}ms: the connection was established but the server never acknowledged the channel open. No remote process was started — this is a pre-spawn transport failure, not a mid-command timeout`,
        { phase: 'channel-open-timeout', timeoutMs },
        'Retry the call. If it reproduces, check the sshd service state on the host and any NAT/firewall path between them — the socket may be blackholed.',
      ),
    );
  }, timeoutMs);
  client.on('error', onError);
  client.on('close', onClose);
  try {
    open((err, val) => {
      if (err) fail(mapAuthError(err));
      else settle(null, val);
    });
  } catch (e) {
    fail(e instanceof Error ? e : new Error(String(e)));
  }
}

// The shell family a session's remote login uses. Windows OpenSSH defaults to
// cmd.exe (no printf/$?/{ … ; }), so the completion marker must be phrased per
// shell — a marker the shell cannot produce is the difference between "command
// finished, exit captured" and "waiter hangs, the session looks stuck."
export type ShellPlatform = 'posix' | 'windows';

// The lines written to the shell: run <command>, then print <marker> followed by
// the command's exit code, so the reader knows the command reached its end.
export function wrapShellCommand(command: string, marker: string, platform: ShellPlatform = 'posix'): string {
  if (platform === 'windows') {
    // cmd.exe: a CRLF sequences the echo after the command; cmd expands
    // %errorlevel% to the previous command's exit code.
    // (No stdin guard here: cmd has no /dev/null. A command that blocks on
    // stdin on cmd.exe still surfaces as a timeout + resync, never a fake exit.)
    return `${command}\r\necho ${marker}%errorlevel%\r\n`;
  }
  // POSIX: braces run the group in the LIVE shell (cd/env persist — parens would
  // lose them), and `< /dev/null` takes stdin off the tty for the whole group.
  // Without it, a command that reads stdin (nested ssh, read, bare wc/cat)
  // consumes the queued marker line written just below it, so the command
  // finishes with the marker NEVER printed and the reader reports a false
  // TIMEOUT over an idle prompt (issue #1). The closing brace sits on its own
  // line so a command ending in `&` still parses.
  return `{\n${command}\n} < /dev/null\n{ printf '\\n${marker}%s\\n' "$?" 2>/dev/null || echo ${marker}?; } 2>/dev/null\n`;
}

// Scan <buffer> for THIS command's completed marker (`\n<marker><digits>`).
// The number is terminated by any following non-digit, NOT a required newline:
// Windows prompts emit ANSI cursor codes right after the digits (e.g. `…END0`
// ESC[10;1H), so demanding `\r?\n` would never match a real, completed marker.
// The `(?=\D)` lookahead also makes chunked delivery safe — a buffer ending
// mid-number is not accepted until a non-digit (a newline, prompt, or escape)
// proves the number is complete. Returns the exit code and the output up to
// (excluding) the echoed command line, or null if the marker has not completed.
export function parseShellResult(buffer: string, marker: string, platform: ShellPlatform = 'posix'): { exit: string; output: string } | null {
  const re = new RegExp(`\\n${marker}(\\d+)(?=\\D)`);
  const m = re.exec(buffer);
  if (!m) return null;
  // Strip our own injected wrapper line from the reported output: POSIX echoes
  // `{ printf '\n<marker>…`; cmd echoes `echo <marker>%errorlevel%`.
  const echoPrefix = platform === 'windows' ? `echo ${marker}` : `{ printf '\\n${marker}`;
  const echoAt = buffer.lastIndexOf(echoPrefix);
  const cut = echoAt >= 0 && echoAt < m.index ? echoAt : m.index;
  return { exit: m[1], output: buffer.slice(0, cut) };
}

// Strip terminal control sequences (CSI / OSC / two-char ESC) so callers get
// text, not cursor-moves. Windows OpenSSH prompts emit these even with term=dumb.
// Printable text and CR/LF/TAB are preserved.
const ANSI_SEQ = /\x1b(?:\[[0-9;?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-_])/g;
export function stripAnsi(s: string): string {
  return s.replace(ANSI_SEQ, '');
}

function mapAuthError(err: Error): ControlError {
  const msg = err.message || String(err);
  if (/all configured authentication methods failed|no matching key|cannot parse key|Encrypted private/i.test(msg)) {
    return new ControlError('AUTH_FAILED', `SSH authentication failed: ${msg}`);
  }
  if (/ECONNREFUSED/i.test(msg)) {
    return new ControlError(
      'HOST_UNREACHABLE',
      `SSH connection refused: ${msg} — the host answered on the network and rejected the connection, so it is UP but nothing is listening on the SSH port (the service is stopped, not started yet — e.g. seconds after boot — or bound elsewhere)`,
      { reason: 'refused' },
      'the box is reachable and powered on — do NOT wake it. Start the SSH service on the target (e.g. start sshd), or confirm the port; a connection-refused is different from a timeout (that one can mean down).',
    );
  }
  if (/ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|ECONNRESET|Timed out while waiting for handshake/i.test(msg)) {
    return new ControlError('HOST_UNREACHABLE', `SSH connection failed: ${msg}`);
  }
  return new ControlError('INTERNAL', `SSH error: ${msg}`);
}

// A raw TCP open check, independent of SSH negotiation. On failure it returns
// the connect error code (ECONNREFUSED / ETIMEDOUT / ...) so the caller can
// classify a network-level down/refused apart from a handshake failure.
function rawTcpOpen(address: string, port: number, timeoutMs: number): Promise<{ open: boolean; error?: string }> {
  return new Promise((resolve) => {
    const sock: Socket = netConnect({ host: address, port, timeout: timeoutMs });
    let done = false;
    const finish = (open: boolean, error?: string) => {
      if (done) return;
      done = true;
      sock.destroy();
      resolve({ open, error });
    };
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false, 'connect ETIMEDOUT'));
    sock.once('error', (e) => finish(false, `connect ${(e as NodeJS.ErrnoException).code ?? e.message}`));
  });
}

// Pure, testable mapping from an ssh2 handshake failure to a probe outcome,
// given whether the raw TCP connection had already opened. Enforces two honesty
// rules: an AUTHENTICATION failure is NEVER ok:true (ok:true would be reported
// as "ready"/authenticating with a credential we did not resolve); and a
// handshake failure AFTER the port was proven open is a LISTENING verdict
// (tcpOpen true), never a network "down"/"firewalled".
export function probeResultFromError(msg: string, tcpOpen: boolean): { ok: false; error: string; tcpOpen: boolean } {
  if (/all configured authentication|cannot parse key|Encrypted private|Too many authentication/i.test(msg)) {
    return { ok: false, error: 'All configured authentication methods failed', tcpOpen };
  }
  if (tcpOpen) return { ok: false, error: `listening: handshake incomplete (${msg})`, tcpOpen: true };
  return { ok: false, error: msg, tcpOpen: false };
}

export class SshTransport {
  private connections = new Map<string, Promise<Client>>();
  private sessions = new Map<string, ShellSession>();
  private seq = 0;

  private connectKey(host: ResolvedHost, address: string): string {
    return `${host.name}|${address}|${host.ssh.user}`;
  }

  async getConnection(host: ResolvedHost, address: string): Promise<Client> {
    const key = this.connectKey(host, address);
    const inflight = this.connections.get(key);
    if (inflight) return await inflight;

    // SSH-2: register the inflight promise BEFORE the first await. The old
    // shape awaited key rotation before creating/opening the client, so two
    // concurrent first-connects for the same key could both miss the cache,
    // both rotate, and both open - the loser's client was orphaned (socket
    // open, never closed, unreachable for reuse). One async function plus a
    // synchronous map-set closes that window: a concurrent caller can only
    // interleave at a suspension point, and by then the entry exists.
    //
    // Key-rotation seam (Task 3, ruling (a)): cache-MISS path only, managed
    // keys only, rotate-before-first-open — openConnectionInner re-reads the
    // key file on every open, so a successful rotation is picked up by the
    // open that follows. Rotation runs over its OWN one-shot connections
    // (never this pool), so there is no recursion. Every failure here is a
    // warning: connectivity first — the caller's command proceeds on the
    // current key regardless.
    const opening = (async (): Promise<Client> => {
      const privKeyPath = host.ssh.privateKeyPath;
      if (privKeyPath && isRotationManaged(host)) {
        try {
          const outcome = await rotateIfNeeded(
            { hostName: host.name, privateKeyPath: privKeyPath, remoteAuthKeysPath: psSshdAuthKeysPath() },
            createSshAdapters({ address, port: host.ssh.port ?? 22, username: host.ssh.user, privateKeyPath: privKeyPath }),
          );
          if (outcome.status === 'failed' || outcome.status === 'skipped-locked') {
            const detail =
              outcome.status === 'failed'
                ? `${outcome.phase}: ${outcome.error}${outcome.orphanLineLeft ? ' (orphan remote line possible)' : ''}`
                : `lock held (${outcome.lockPath})`;
            console.error(`control-mcp: key rotation for ${host.name} did not complete (${detail}) — proceeding with the current key`);
          }
        } catch (err) {
          console.error(
            `control-mcp: key rotation for ${host.name} threw unexpectedly (${err instanceof Error ? err.message : String(err)}) — proceeding with the current key`,
          );
        }
      }
      return this.openConnection(host, address, key);
    })();
    this.connections.set(key, opening);
    // Once resolved, swap the map entry to a promise that also lets the error/
    // close handlers below compare identity against the live Client.
    const client = await opening.catch((err: unknown) => {
      if (this.connections.get(key) === opening) this.connections.delete(key);
      throw err;
    });
    return client;
  }

  private liveClients = new Map<string, Client>();

  private openConnection(host: ResolvedHost, address: string, key: string): Promise<Client> {
    return this.openConnectionInner(host, address, key);
  }

  private async openConnectionInner(host: ResolvedHost, address: string, key: string): Promise<Client> {
    const keyPath = host.ssh.privateKeyPath ? requirePrivateKey(host.ssh.privateKeyPath, host.name) : undefined;
    const secret = readPasswordFromEnv(host.name, host.ssh.passwordEnv) ?? (host.ssh.password ? { value: host.ssh.password, source: 'config' } : undefined);
    if (!keyPath && !secret) {
      throw new ControlError('AUTH_FAILED', `No usable SSH credential for host "${host.name}": configure privateKeyPath or password/passwordEnv`, { host: host.name });
    }
    const cfg: ConnectConfig = {
      host: address,
      port: host.ssh.port ?? 22,
      username: host.ssh.user,
      readyTimeout: 15000,
      keepaliveInterval: 15000,
      // SSH-1 companion: the interval alone never kills a blackholed socket —
      // ssh2 only gives up after keepaliveCountMax unacked keepalives, so
      // without a cap an established-then-dead peer hangs around forever.
      // 3 x 15s ≈ 45s to declare a dead peer.
      keepaliveCountMax: 3,
      algorithms: undefined,
    };
    if (keyPath) cfg.privateKey = readFileSync(keyPath);
    if (secret) cfg.password = secret.value;

    const client = new Client();
    await new Promise<void>((resolve, reject) => {
      const onErr = (err: Error) => {
        client.removeListener('ready', onReady);
        reject(mapAuthError(err));
      };
      const onReady = () => {
        client.removeListener('error', onErr);
        resolve();
      };
      client.once('error', onErr);
      client.once('ready', onReady);
      client.connect(cfg);
    });
    client.on('error', () => {
      // Only evict this exact client; a reconnect may already own the key.
      if (this.liveClients.get(key) === client) {
        this.liveClients.delete(key);
        this.connections.delete(key);
      }
    });
    client.on('close', () => {
      if (this.liveClients.get(key) === client) {
        this.liveClients.delete(key);
        this.connections.delete(key);
      }
      for (const [, s] of this.sessions) if (s.host === host.name) s.closed = true;
    });
    this.liveClients.set(key, client);
    return client;
  }

  async probe(host: ResolvedHost, address: string): Promise<{ ok: boolean; error?: string; tcpOpen?: boolean }> {
    // Establish the network-level fact INDEPENDENTLY of the SSH handshake first:
    // does the port accept a raw TCP connection at all? This separates "service
    // down / firewalled" (TCP fails) from "a daemon is answering but the
    // handshake did not finish" — e.g. an ECONNRESET during sshd's post-boot
    // settling window, or an algorithm mismatch — which must NEVER be reported
    // as "service down" (see probeResultFromError / classifySshState). The
    // handshake budget matches the real connect (15s), not the old 5s, so a
    // slow-but-healthy service is not cut off.
    const tcp = await rawTcpOpen(address, host.ssh.port ?? 22, 4000);
    if (!tcp.open) return { ok: false, error: tcp.error ?? 'connect ETIMEDOUT', tcpOpen: false };

    const client = new Client();
    try {
      const keyPath = host.ssh.privateKeyPath ? expandPath(host.ssh.privateKeyPath) : undefined;
      await new Promise<void>((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('Timed out while waiting for handshake')), 15000);
        client.once('error', (e) => {
          clearTimeout(t);
          reject(e);
        });
        client.once('ready', () => {
          clearTimeout(t);
          resolve();
        });
        const cfg: ConnectConfig = {
          host: address,
          port: host.ssh.port ?? 22,
          username: host.ssh.user,
          readyTimeout: 12000,
        };
        if (keyPath && requirePrivateKeyExists(keyPath)) cfg.privateKey = readFileSync(keyPath);
        const secret = readPasswordFromEnv(host.name, host.ssh.passwordEnv) ?? (host.ssh.password ? { value: host.ssh.password, source: 'config' } : undefined);
        if (secret) cfg.password = secret.value;
        client.connect(cfg);
      });
      return { ok: true, tcpOpen: true };
    } catch (err) {
      return probeResultFromError((err as Error).message || String(err), true);
    } finally {
      try { client.end(); } catch { /* already gone */ }
      try { client.destroy(); } catch { /* already gone */ }
    }
  }

  async exec(
    host: ResolvedHost,
    address: string,
    command: string,
    opts: { timeoutMs?: number; stdinData?: string } = {},
  ): Promise<ExecResult> {
    const client = await this.getConnection(host, address);
    const started = Date.now();
    return new Promise<ExecResult>((resolve, reject) => {
      let settled = false;
      let cleanup = (): void => {};
      const settle = (r: ExecResult): void => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve(r);
      };
      openChannel<ClientChannel>(
        client,
        (cb) => client.exec(command, { env: { AI_AGENT: 'control-mcp' } }, cb),
        (err, channel) => {
        if (err) return reject(err); // pre-mapped by openChannel: open error, deadline, or client death
        const outChunks: Buffer[] = [];
        const errChunks: Buffer[] = [];
        let outLen = 0;
        let errLen = 0;
        let truncated = false;
        let timedOut = false;
        let sawExit = false;
        let exitCode: number | null | undefined;
        let exitSignal: string | null | undefined;
        let timer: ReturnType<typeof setTimeout> | undefined;

        // Decode to a UTF-8 boundary so the byte cap never leaves a lone
        // replacement char from a split multibyte sequence. The cut math lives
        // in cutAtCodepointBoundary (utf8.ts) so the file-read path and this
        // exec path cannot drift apart.
        const decodeCap = (chunks: Buffer[]): string => {
          const buf = Buffer.concat(chunks);
          if (buf.length <= MAX_OUTPUT_BYTES) return buf.toString('utf8');
          return cutAtCodepointBoundary(buf, MAX_OUTPUT_BYTES).toString('utf8');
        };

        // S2 (audit cycle 1, F2): a channel/client death BEFORE an exit status
        // means the command's outcome is UNKNOWN. Report exactly that — never
        // a normal-looking completion (close-without-exit used to resolve as
        // code:null), never a silent hang to the timeout. Partial output is
        // preserved; the remote process may still be running.
        const lostResult = (cause: string): ExecResult => ({
          stdout: decodeCap(outChunks),
          stderr:
            decodeCap(errChunks) +
            `\n[connection lost mid-command (${cause}): no exit status was received; the remote process state is UNKNOWN — it may still be running]`,
          code: null,
          signal: null,
          truncated,
          timedOut: false,
          connectionLost: true,
          durationMs: Date.now() - started,
        });

        channel.on('exit', (c?: number | null, s?: string | null) => {
          // Process finished: cancel the deadline so a command that exits right
          // around the timeout keeps its real exit code instead of being
          // reported as timed out with the code discarded.
          if (timer) clearTimeout(timer);
          sawExit = true;
          exitCode = c ?? null;
          exitSignal = s ?? null;
        });
        timer = setTimeout(() => {
          // Ask the remote side (via the channel signal extension) to terminate,
          // then hard-close. Whether the server honored TERM can only be observed
          // through the exit/close signal field, so we never assert delivery here.
          timedOut = true;
          try {
            channel.signal('TERM');
          } catch {
            /* server may not support the signal extension */
          }
          channel.destroy();
        }, opts.timeoutMs ?? 30000);

        channel.on('data', (d: Buffer) => {
          if (outLen >= MAX_OUTPUT_BYTES) return (truncated = true);
          outChunks.push(d);
          outLen += d.length;
          if (outLen > MAX_OUTPUT_BYTES) truncated = true;
        });
        channel.stderr.on('data', (d: Buffer) => {
          if (errLen >= MAX_OUTPUT_BYTES) return (truncated = true);
          errChunks.push(d);
          errLen += d.length;
          if (errLen > MAX_OUTPUT_BYTES) truncated = true;
        });

        channel.on('close', (code?: number | null, signal?: string | null) => {
          clearTimeout(timer);
          if (settled) return;
          if (!sawExit && !timedOut) {
            // Closed without an exit status: the connection (or the channel)
            // died mid-command. Outcome unknown — say so, keep partial output.
            settle(
              lostResult(
                signal ? `channel closed with signal ${signal}` : 'channel closed without exit status',
              ),
            );
            return;
          }
          settle({
            stdout: decodeCap(outChunks),
            stderr: timedOut
              ? (decodeCap(errChunks) + '\n[timeout: TERM was requested and the channel closed; if the server does not honor the signal extension, or the process ignores it, the remote process may still be running]').slice(-MAX_OUTPUT_BYTES)
              : decodeCap(errChunks),
            code: timedOut ? null : exitCode ?? code ?? null,
            // Report only the signal the server actually delivered via exit/close.
            // ssh2 sends undefined (not null) on a clean exit; normalize so callers
            // can compare against null. On timeout, TERM is only reflected here if
            // the server confirmed it; otherwise null (delivery unobserved).
            signal: exitSignal ?? signal ?? null,
            truncated,
            timedOut,
            durationMs: Date.now() - started,
          });
        });
        channel.on('error', (e: Error) => {
          clearTimeout(timer);
          if (settled) return;
          // Channel-level transport death: same honesty rule as close-
          // without-exit — partial output + connectionLost, not a bare
          // rejection that discards what the command already produced.
          settle(lostResult(`channel error: ${e.message}`));
        });

        // Client-level guards (S2): a pooled client that dies (socket reset,
        // host gone) must not leave a pending exec hanging even if ssh2 never
        // propagates the death to the channel. Listeners are removed on settle
        // so they never fire on later commands of the same client.
        const onClientLost = (what: string) => (e?: Error): void => {
          if (settled || sawExit) return;
          settle(lostResult(`client ${what}${e ? `: ${e.message}` : ''}`));
        };
        const clientErr = onClientLost('error');
        const clientClose = onClientLost('close');
        client.on('error', clientErr);
        client.on('close', clientClose);
        cleanup = () => {
          client.removeListener('error', clientErr);
          client.removeListener('close', clientClose);
        };

        if (opts.stdinData !== undefined) {
          channel.end(opts.stdinData);
        } else {
          channel.end();
        }
      });
    });
  }

  async openShell(host: ResolvedHost, address: string, cols = 120, rows = 40): Promise<ShellSession> {
    const client = await this.getConnection(host, address);
    const channel = await new Promise<ClientChannel>((resolve, reject) => {
      openChannel<ClientChannel>(
        client,
        (cb) => client.shell({ cols, rows, term: 'dumb' }, cb),
        (err, ch) => {
          if (err) return reject(err); // pre-mapped by openChannel: open error, deadline, or client death
          resolve(ch);
        },
      );
    });
    const id = `sh-${++this.seq}`;
    const session: ShellSession = {
      id,
      host: host.name,
      address,
      user: host.ssh.user,
      os: host.os,
      createdAt: Date.now(),
      lastUsedAt: Date.now(),
      cwd: null,
      channel,
      buffer: '',
      pending: [],
      closed: false,
      cmdSeq: 0,
    };
    // Chunk boundaries can split a multibyte UTF-8 sequence; a per-stream
    // StringDecoder holds the partial sequence until it completes instead of
    // decoding each chunk in isolation (which would yield U+FFFD phantoms).
    const outDecoder = new StringDecoder('utf8');
    const errDecoder = new StringDecoder('utf8');
    channel.on('data', (d: Buffer) => this.onShellData(session, outDecoder.write(d)));
    channel.stderr.on('data', (d: Buffer) => this.onShellData(session, errDecoder.write(d)));
    channel.on('close', () => {
      session.closed = true;
      // Flush decoders BEFORE rejecting pending waiters: a stream that ends
      // mid-multibyte-sequence must not drop the held bytes silently.
      // StringDecoder.end() surfaces a genuinely incomplete tail as U+FFFD,
      // which the sanitizer layer labels as undecodable bytes — never passed
      // off as content. A complete sequence simply yields nothing here.
      for (const rest of [outDecoder.end(), errDecoder.end()]) {
        if (rest) this.onShellData(session, rest);
      }
      for (const p of session.pending) {
        clearTimeout(p.timer);
        p.reject(new ControlError('SESSION_GONE', `Shell session ${id} closed`));
      }
      session.pending = [];
      // A dead shell must not linger in the map: callers get SESSION_GONE
      // immediately instead of after a safety-gate round-trip.
      if (this.sessions.get(id) === session) this.sessions.delete(id);
    });
    this.sessions.set(id, session);
    // Give the login banner a moment to arrive, then clear it so the first
    // sentinel-delimited command starts from an empty buffer.
    await new Promise<void>((resolve) => setTimeout(resolve, 1500));
    session.buffer = '';
    return session;
  }

  private onShellData(session: ShellSession, text: string) {
    session.buffer += text;
    if (session.buffer.length > MAX_OUTPUT_BYTES) {
      // Head-drop: the earliest bytes are lost. Mark it so the tail is not
      // presented to the caller as the command's complete output.
      session.buffer = session.buffer.slice(-MAX_OUTPUT_BYTES);
      session.droppedFromBuffer = true;
    }
    // Resolve only when a FULL sentinel line has arrived: the shell echoes our
    // own command back (with \r), so require the copy that starts on its own
    // line and ends with "<digits>\n" — an echoed fragment like '%s\n' never
    // matches this. The echo of the wrapped printf itself is stripped below.
    const waiters = session.pending;
    if (waiters.length === 0) return;
    // Match only the CURRENT command's marker. A stale marker from a different
    // command (e.g. one that timed out earlier and finished late) is never seen
    // here — which is exactly what makes post-timeout recovery safe.
    const w = waiters[0];
    const res = parseShellResult(session.buffer, w.marker);
    if (!res) return;
    session.buffer = '';
    clearTimeout(w.timer);
    session.pending.splice(0, 1);
    const note = session.droppedFromBuffer
      ? '\n[output exceeded the 2 MiB capture cap; earlier bytes were dropped]'
      : '';
    session.droppedFromBuffer = false;
    w.resolve(stripAnsi(res.output) + `\n[exit ${res.exit}]` + note);
  }

  // Wait for a specific command's marker. Resolves {output, timedOut}; on a
  // timeout it does NOT poison the session (recovery happens on the next
  // runInShell) — the stale marker is simply left unmatched, because every
  // command's marker is unique.
  private waitMarker(session: ShellSession, marker: string, timeoutMs: number): Promise<{ output: string; timedOut: boolean }> {
    return new Promise((resolve, reject) => {
      if (session.closed) return reject(new ControlError('SESSION_GONE', `Shell session ${session.id} closed`));
      const timer = setTimeout(() => {
        const idx = session.pending.findIndex((p) => p.timer === timer);
        if (idx >= 0) session.pending.splice(idx, 1);
        const out = session.buffer;
        session.buffer = '';
        resolve({ output: stripAnsi(out) + '\n[timeout: sentinel not seen; command may still be running]', timedOut: true });
      }, timeoutMs);
      session.pending.push({ marker, resolve: (v) => resolve({ output: v, timedOut: false }), reject, timer });
    });
  }

  // Bring a session that timed out back to a clean prompt WITHOUT discarding it:
  // interrupt the stuck foreground job with Ctrl-C, let the line editor settle,
  // then run a unique probe whose marker proves the shell is idle again. The
  // interactive shell's cwd and environment survive the interrupt, so context is
  // kept. Returns false only if the shell stays wedged (a SIGINT-ignoring hang),
  // in which case the caller must close the session.
  private async resyncShell(session: ShellSession, timeoutMs: number): Promise<boolean> {
    session.channel.write('\x03');
    await new Promise<void>((r) => setTimeout(r, RESYNC_SETTLE_MS));
    session.buffer = '';
    const platform: ShellPlatform = session.os === 'windows' ? 'windows' : 'posix';
    // A no-op any shell runs and returns from, so the probe marker proves the
    // prompt is back: rem (cmd) / true (POSIX).
    const idle = platform === 'windows' ? 'rem ctl-resync' : 'true';
    const probe = sentinelFor(session.id, ++session.cmdSeq);
    session.channel.write(wrapShellCommand(idle, probe, platform));
    const { timedOut } = await this.waitMarker(session, probe, timeoutMs);
    return !timedOut;
  }

  async runInShell(sessionId: string, command: string, timeoutMs = 30000): Promise<{ output: string; closed: boolean; timedOut: boolean; resynced: boolean }> {
    const session = this.sessions.get(sessionId);
    if (!session) throw new ControlError('SESSION_GONE', `No such shell session: ${sessionId}`);
    if (session.closed) throw new ControlError('SESSION_GONE', `Shell session ${sessionId} is closed`);
    if (session.pending.length > 0) {
      throw new ControlError('BAD_ARGS', `Shell session ${sessionId} still has a command in flight; wait for it or close the session`);
    }
    session.lastUsedAt = Date.now();
    let resynced = false;
    if (session.needsResync) {
      // A previous command timed out and the shell may still be busy with it.
      // Recover in place (cwd/env preserved) rather than discarding the session.
      const ok = await this.resyncShell(session, Math.min(timeoutMs, RESYNC_TIMEOUT_MS));
      if (!ok) {
        session.needsResync = true;
        throw new ControlError(
          'SESSION_GONE',
          `Shell session ${sessionId} is still busy after an interrupt — the earlier timed-out command did not stop, so its output/exit cannot be attributed and further commands would queue behind it.`,
          { sessionId },
          'close this session with the shell tool\'s close action and open a fresh one; the stuck command may ignore Ctrl-C or still be streaming output, so do not keep sending commands here.',
        );
      }
      resynced = true;
    }
    // Each command gets a unique marker (session id + command sequence), so a
    // late marker from a previous command can never be attributed to this one.
    const platform: ShellPlatform = session.os === 'windows' ? 'windows' : 'posix';
    const marker = sentinelFor(session.id, ++session.cmdSeq);
    session.channel.write(wrapShellCommand(command, marker, platform));
    const { output, timedOut } = await this.waitMarker(session, marker, timeoutMs);
    session.needsResync = timedOut;
    return { output, closed: session.closed, timedOut, resynced };
  }

  getSession(id: string): ShellSession | undefined {
    return this.sessions.get(id);
  }

  listSessions(): Array<Omit<ShellSession, 'channel' | 'buffer' | 'pending'>> {
    return [...this.sessions.values()].map((s) => ({
      id: s.id,
      host: s.host,
      address: s.address,
      user: s.user,
      os: s.os,
      createdAt: s.createdAt,
      lastUsedAt: s.lastUsedAt,
      cwd: s.cwd,
      closed: s.closed,
      cmdSeq: s.cmdSeq,
      needsResync: Boolean(s.needsResync),
    }));
  }

  async closeShell(sessionId: string): Promise<boolean> {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    session.channel.end();
    session.channel.close();
    this.sessions.delete(sessionId);
    return true;
  }

  private getSftp(host: ResolvedHost, address: string): Promise<SFTPWrapper> {
    return new Promise((resolve, reject) => {
      this.getConnection(host, address).then(
        (client) =>
          openChannel<SFTPWrapper>(
            client,
            (cb) => client.sftp(cb),
            (err, sftp) => (err ? reject(err) : resolve(sftp)), // pre-mapped by openChannel: open error, deadline, or client death
          ),
        reject,
      );
    });
  }

  async uploadFile(
    host: ResolvedHost,
    address: string,
    localPath: string,
    remotePath: string,
    onProgress?: (p: TransferProgress) => void,
  ): Promise<{ bytes: number; remoteBytes: number | null; verified: boolean }> {
    const sftp = await this.getSftp(host, address);
    const resolved = expandPath(localPath);
    let remoteBytes: number | null = null;
    try {
      // fastPut streams from disk; do not also readFileSync the whole file.
      await new Promise<void>((resolve, reject) => {
        sftp.fastPut(resolved, remotePath, (err) => (err ? reject(new ControlError('REMOTE_ERROR', `SFTP upload failed: ${err.message}`, { code: (err as { code?: number }).code })) : resolve()));
      });
      // Measure the size that actually landed; a local statSync proves nothing
      // about the remote side (full filesystem, quota, partial write).
      remoteBytes = await new Promise<number | null>((resolve) => {
        sftp.stat(remotePath, (err, st) => resolve(err ? null : Number(st.size)));
      });
    } finally {
      sftp.end();
    }
    const bytes = statSync(resolved).size;
    const verified = remoteBytes !== null && remoteBytes === bytes;
    onProgress?.({ bytes, total: bytes });
    return { bytes, remoteBytes, verified };
  }

  async downloadFile(
    host: ResolvedHost,
    address: string,
    remotePath: string,
    localPath: string,
  ): Promise<{ bytes: number; remoteBytes: number | null; verified: boolean }> {
    const sftp = await this.getSftp(host, address);
    const resolved = expandPath(localPath);
    let remoteBytes: number | null = null;
    try {
      await new Promise<void>((resolve, reject) => {
        sftp.fastGet(remotePath, resolved, (err) =>
          err ? reject(new ControlError('REMOTE_ERROR', `SFTP download failed: ${err.message}`, { code: (err as { code?: number }).code })) : resolve(),
        );
      });
      // The remote source size, so callers can compare against the local file
      // that was written rather than trusting one side alone.
      remoteBytes = await new Promise<number | null>((resolve) => {
        sftp.stat(remotePath, (err, st) => resolve(err ? null : Number(st.size)));
      });
    } finally {
      sftp.end();
    }
    const bytes = statSync(resolved).size;
    return { bytes, remoteBytes, verified: remoteBytes !== null && remoteBytes === bytes };
  }

  async listDir(host: ResolvedHost, address: string, remotePath: string): Promise<Array<{ name: string; size: number; type: string; mode: number; mtime: number }>> {
    const sftp = await this.getSftp(host, address);
    try {
      const entries = await new Promise<Array<{ filename: string; attrs: import('ssh2').Stats }>>((resolve, reject) => {
        sftp.readdir(remotePath, (err, list) =>
          err ? reject(new ControlError('REMOTE_ERROR', `SFTP readdir failed: ${err.message}`, { code: (err as { code?: number }).code })) : resolve(list),
        );
      });
      return entries.map((e) => {
        // st_mode's file-type bits, not the raw integer, are what a reader means
        // by "type"; keep the raw mode alongside for detail.
        const mode = Number(e.attrs.mode ?? 0);
        const kind = mode & 0xf000;
        const type =
          kind === 0x4000 ? 'dir' : kind === 0xa000 ? 'link' : kind === 0x8000 ? 'file'
          : kind === 0x1000 ? 'fifo' : kind === 0x2000 ? 'char' : kind === 0x6000 ? 'block'
          : kind === 0xc000 ? 'socket' : 'other';
        return { name: e.filename, size: Number(e.attrs.size ?? 0), type, mode, mtime: Number(e.attrs.mtime ?? 0) * 1000 };
      });
    } finally {
      sftp.end();
    }
  }

  // Bounded remote read over SFTP: streams and stops once maxBytes is exceeded,
  // so reading a very large file never loads it all into memory. ENOENT maps to
  // BAD_ARGS (a missing file / directory is an argument problem, not a remote
  // fault); anything else stays REMOTE_ERROR.
  async readRemoteFile(
    host: ResolvedHost,
    address: string,
    remotePath: string,
    opts: { maxBytes: number },
  ): Promise<{ buffer: Buffer; truncated: boolean; size: number }> {
    const sftp = await this.getSftp(host, address);
    try {
      return await new Promise<{ buffer: Buffer; truncated: boolean; size: number }>((resolve, reject) => {
        const rs = sftp.createReadStream(remotePath);
        const chunks: Buffer[] = [];
        let len = 0;
        let overflow = false;
        let settled = false;
        rs.on('data', (d: Buffer) => {
          if (overflow) return;
          chunks.push(d);
          len += d.length;
          if (len > opts.maxBytes) {
            overflow = true;
            settled = true;
            try {
              rs.destroy();
            } catch {
              /* already closing */
            }
            // Cut at a codepoint boundary: a raw subarray here could split a
            // multibyte sequence, and the phantom U+FFFD would be presented as
            // file content (measured: maxBytes=179 on a file of € signs).
            resolve({
              buffer: cutAtCodepointBoundary(Buffer.concat(chunks, len), opts.maxBytes),
              truncated: true,
              size: len,
            });
          }
        });
        rs.on('end', () => {
          if (!settled) {
            settled = true;
            resolve({ buffer: Buffer.concat(chunks, len), truncated: false, size: len });
          }
        });
        rs.on('error', (err: Error) => {
          if (settled) return;
          settled = true;
          const code = (err as { code?: number }).code;
          if (code === 2 || /no such file|enoent|not exist|is a directory/i.test(err.message)) {
            reject(new ControlError('BAD_ARGS', `No such remote file to read: ${remotePath}`, { remotePath }, 'confirm the path with file_find list — a missing file or a directory cannot be read'));
          } else {
            reject(new ControlError('REMOTE_ERROR', `SFTP read failed: ${err.message}`, { code }));
          }
        });
      });
    } finally {
      sftp.end();
    }
  }

  async writeRemoteFile(
    host: ResolvedHost,
    address: string,
    remotePath: string,
    content: Buffer,
    opts: { append: boolean },
  ): Promise<{ bytes: number }> {
    const sftp = await this.getSftp(host, address);
    try {
      await new Promise<void>((resolve, reject) => {
        const ws = sftp.createWriteStream(remotePath, { flags: opts.append ? 'a' : 'w' });
        let settled = false;
        const done = () => {
          if (!settled) {
            settled = true;
            resolve();
          }
        };
        ws.on('close', done);
        ws.on('finish', done);
        ws.on('error', (err: Error) => {
          if (settled) return;
          settled = true;
          reject(new ControlError('REMOTE_ERROR', `SFTP write failed: ${err.message}`, { code: (err as { code?: number }).code }));
        });
        ws.end(content);
      });
      return { bytes: content.length };
    } finally {
      sftp.end();
    }
  }

  // stat with an honest null for "no such file" so callers can guard overwrites
  // without treating a missing file as an error.
  async statRemote(
    host: ResolvedHost,
    address: string,
    remotePath: string,
  ): Promise<{ size: number; mtime: number; isDirectory: boolean } | null> {
    const sftp = await this.getSftp(host, address);
    try {
      return await new Promise((resolve, reject) => {
        sftp.stat(remotePath, (err, st) => {
          if (err) {
            const code = (err as { code?: number }).code;
            if (code === 2 || /no such file|enoent|not exist/i.test(err.message)) return resolve(null);
            return reject(new ControlError('REMOTE_ERROR', `SFTP stat failed: ${err.message}`, { code }));
          }
          const mode = Number(st?.mode ?? 0);
          resolve({ size: Number(st?.size ?? 0), mtime: Number(st?.mtime ?? 0) * 1000, isDirectory: (mode & 0xf000) === 0x4000 });
        });
      });
    } finally {
      sftp.end();
    }
  }

  closeAll(): void {
    for (const [, s] of this.sessions) {
      try {
        s.channel.end();
        s.channel.close();
      } catch {
        /* ignore */
      }
    }
    this.sessions.clear();
    for (const [, pending] of this.connections) {
      void pending.then(
        (client) => {
          try {
            client.end();
            client.destroy();
          } catch {
            /* ignore */
          }
        },
        () => undefined,
      );
    }
    this.connections.clear();
    // Honesty: liveClients tracks the same Client objects by connect key;
    // leaving it populated after dispose would keep dead-client references
    // alive and make the bookkeeping lie about what is live.
    this.liveClients.clear();
  }
}

function requirePrivateKeyExists(p: string): boolean {
  try {
    statSync(p);
    return true;
  } catch {
    return false;
  }
}

export function errCodeFromSsh(err: unknown): ErrCode {
  if (err instanceof ControlError) return err.code;
  return 'INTERNAL';
}
