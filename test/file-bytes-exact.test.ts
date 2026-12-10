// Byte-exactness pins for the transfer paths. The operator's requirement:
// file_upload/file_download and adb_pull/adb_push must stay byte-exact for
// content containing NUL, ESC, and CRLF — pinned, not assumed.
//
// What CAN be pinned here:
//   - our code never decodes, re-encodes, or transforms the payload (the
//     hostile fixture contains NUL and a lone 0x85 byte: any toString/re-from
//     round trip would corrupt them into U+FFFD sequences, failing equality);
//   - the exact argv/paths handed to the transfer mechanism;
//   - the reported byte counts are the measured sizes, not estimates.
//
// What CANNOT be pinned here (admitted gap): the byte fidelity of ssh2's
// fastPut/fastGet and of the adb binary itself — those run outside this
// process. What we control is everything before and after the hand-off.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { mkdtempSync, readFileSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Client, type SFTPWrapper } from 'ssh2';
import type { ClientSFTPCallback } from 'ssh2';
import { SshTransport } from '../src/transports/ssh.js';
import { pullFile, pushFile } from '../src/transports/adb.js';
import { expandPath } from '../src/config/secrets.js';
import type { ResolvedHost } from '../src/hosts/store.js';

// Hostile payload: NUL, an ESC-started CSI, CRLF, a lone 0x85 (invalid UTF-8
// alone), a valid 2-byte UTF-8 char, LF. Any text decode/re-encode corrupts it.
const HOSTILE = Buffer.from([0x41, 0x00, 0x1b, 0x5b, 0x33, 0x31, 0x6d, 0x0d, 0x0a, 0x85, 0xc3, 0xa9, 0x0a]);

// --- stubbed child_process for the adb paths (same pattern as
// test/adb-hardening.test.ts: capture argv, script the outcome) --------------
const h = vi.hoisted(() => ({
  calls: [] as { cmd: string; args: string[] }[],
  script: {} as { code?: number; onCall?: (args: string[]) => void },
}));

vi.mock('node:child_process', () => {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const make = (): any => {
    const map = new Map<string, ((...a: unknown[]) => void)[]>();
    return {
      on(name: string, fn: (...a: unknown[]) => void) {
        map.set(name, [...(map.get(name) ?? []), fn]);
      },
      once(name: string, fn: (...a: unknown[]) => void) {
        const wrapped = (...a: unknown[]) => {
          map.set(name, (map.get(name) ?? []).filter((x) => x !== wrapped));
          fn(...a);
        };
        map.set(name, [...(map.get(name) ?? []), wrapped]);
      },
      emit(name: string, ...args: unknown[]) {
        for (const fn of [...(map.get(name) ?? [])]) fn(...args);
      },
    };
  };
  const spawn = (cmd: string, args: string[] = [], _opts: unknown = {}): any => {
    const child: any = make();
    child.stdout = make();
    child.stderr = make();
    child.exitCode = null;
    child.signalCode = null;
    child.kill = () => true;
    h.calls.push({ cmd, args });
    setImmediate(() => {
      const script = h.script ?? {};
      try {
        script.onCall?.(args);
      } catch {
        /* a throwing side effect must not wedge the child */
      }
      child.exitCode = script.code ?? 0;
      child.emit('close', child.exitCode, null);
    });
    return child;
  };
  return { spawn, default: { spawn } };
});

describe('adb pull/push stay byte-exact (pinned, not assumed)', () => {
  let dir: string;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-bytes-'));
    h.calls = [];
    h.script = {};
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('adb pull: the file adb lands is returned with its measured size, untransformed', async () => {
    const local = join(dir, 'pulled.bin');
    h.script = {
      code: 0,
      onCall: (args) => {
        // Stand in for the adb child writing the remote bytes locally.
        writeFileSync(args[4], HOSTILE);
      },
    };
    const res = await pullFile('TESTSERIAL', '/sdcard/hostile.bin', local);
    expect(res.bytes).toBe(HOSTILE.length);
    expect(readFileSync(local)).toEqual(HOSTILE);
    // argv passthrough: serial, remote, and local arrive exactly as given.
    expect(h.calls[0].args).toEqual(['-s', 'TESTSERIAL', 'pull', '/sdcard/hostile.bin', local]);
  });

  it('adb push: the local file is handed to adb untouched and the size is measured', async () => {
    const local = join(dir, 'pushed.bin');
    writeFileSync(local, HOSTILE);
    h.script = { code: 0 };
    const res = await pushFile('TESTSERIAL', local, '/sdcard/hostile.bin');
    expect(res.bytes).toBe(HOSTILE.length);
    expect(h.calls[0].args).toEqual(['-s', 'TESTSERIAL', 'push', local, '/sdcard/hostile.bin']);
    // Our code never reads the payload: it is still exactly what we wrote.
    expect(readFileSync(local)).toEqual(HOSTILE);
  });
});

// --- SFTP seam: drive uploadFile/downloadFile through a fake sftp channel ----
describe('SFTP upload/download hand the bytes over untouched', () => {
  let dir: string;
  let keyPath: string;
  let fastPutCalls: Array<[string, string]>;
  let fastGetCalls: Array<[string, string]>;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-sftp-'));
    keyPath = join(dir, 'k.ed25519');
    writeFileSync(keyPath, 'not-a-real-key\n', 'utf8');
    fastPutCalls = [];
    fastGetCalls = [];
    vi.spyOn(Client.prototype, 'connect').mockImplementation(function (this: Client) {
      this.emit('ready');
      return this;
    });
    const fakeSftp = {
      fastPut: (local: string, remote: string, cb: (err?: Error | null) => void) => {
        fastPutCalls.push([local, remote]);
        cb(null);
      },
      fastGet: (remote: string, local: string, cb: (err?: Error | null) => void) => {
        fastGetCalls.push([remote, local]);
        // Stand in for the server pushing bytes: write the hostile payload.
        writeFileSync(local, HOSTILE);
        cb(null);
      },
      stat: (_remote: string, cb: (err: Error | null, st: { size: number }) => void) => {
        cb(null, { size: HOSTILE.length });
      },
      end: () => {},
    };
    vi.spyOn(Client.prototype, 'sftp').mockImplementation(function (
      this: Client,
      cb: ClientSFTPCallback,
    ) {
      setImmediate(() => cb(undefined, fakeSftp as unknown as SFTPWrapper));
      return this;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    rmSync(dir, { recursive: true, force: true });
  });

  function host(): ResolvedHost {
    return {
      name: 'sftp-host',
      address: '192.0.2.79',
      alternateAddresses: [],
      os: 'linux',
      ssh: { port: 22, user: 'u', privateKeyPath: keyPath },
    } as unknown as ResolvedHost;
  }

  it('uploadFile passes the local path over untouched and reports measured sizes', async () => {
    const local = join(dir, 'up.bin');
    writeFileSync(local, HOSTILE);
    const t = new SshTransport();
    const res = await t.uploadFile(host(), '192.0.2.79', local, '/remote/up.bin');
    expect(fastPutCalls).toHaveLength(1);
    expect(fastPutCalls[0][0]).toBe(expandPath(local));
    expect(fastPutCalls[0][1]).toBe('/remote/up.bin');
    expect(res.bytes).toBe(HOSTILE.length);
    expect(res.remoteBytes).toBe(HOSTILE.length);
    expect(res.verified).toBe(true);
  });

  it('downloadFile writes what the server sent, byte for byte, and verifies the size', async () => {
    const local = join(dir, 'down.bin');
    const t = new SshTransport();
    const res = await t.downloadFile(host(), '192.0.2.79', '/remote/down.bin', local);
    expect(fastGetCalls).toHaveLength(1);
    expect(fastGetCalls[0]).toEqual(['/remote/down.bin', expandPath(local)]);
    // The decisive assertion: NUL and lone 0x85 survive — a decode/re-encode
    // anywhere in our path would have turned them into U+FFFD bytes.
    expect(readFileSync(local)).toEqual(HOSTILE);
    expect(res.bytes).toBe(HOSTILE.length);
    expect(res.verified).toBe(true);
  });
});