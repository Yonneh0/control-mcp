// listDevices must not fail open: a failed or incomplete `adb devices`
// enumeration is not an empty device list. Before this guard, a dead adb
// server, a kill, or a timeout surfaced to adb_status as "0 device(s)" -
// an optimistic zero where the honest answer is "the enumeration failed".
// The child_process stub mirrors test/adb-hardening.test.ts: no adb binary
// and no device is ever touched.

import { beforeEach, describe, expect, it, vi } from 'vitest';
import { listDevices } from '../src/transports/adb.js';

interface Script {
  stdout?: string | Buffer;
  stderr?: string | Buffer;
  code?: number | null;
  signal?: string | null;
  spawnError?: { message: string; code?: string };
}

const h = vi.hoisted(() => ({
  calls: [] as { cmd: string; args: string[] }[],
  script: {} as Script,
}));

vi.mock('node:child_process', () => {
  type Fn = (...args: any[]) => void;
  const make = () => {
    const map = new Map<string, Fn[]>();
    return {
      on(name: string, fn: Fn) {
        map.set(name, [...(map.get(name) ?? []), fn]);
      },
      once(name: string, fn: Fn) {
        const wrapped: Fn = (...a) => {
          map.set(name, (map.get(name) ?? []).filter((x) => x !== wrapped));
          fn(...a);
        };
        map.set(name, [...(map.get(name) ?? []), wrapped]);
      },
      emit(name: string, ...args: any[]) {
        for (const fn of [...(map.get(name) ?? [])]) fn(...args);
      },
    };
  };
  const spawn = (cmd: string, args: string[] = [], _opts: unknown = {}): any => {
    const child: any = make();
    const out = make();
    const err = make();
    child.stdout = out;
    child.stderr = err;
    child.exitCode = null;
    child.signalCode = null;
    child.kill = () => true;
    h.calls.push({ cmd, args });
    const script: Script = h.script ?? {};
    setImmediate(() => {
      if (script.spawnError) {
        const e: any = new Error(script.spawnError.message);
        if (script.spawnError.code) e.code = script.spawnError.code;
        child.emit('error', e);
        return;
      }
      if (script.stdout !== undefined) {
        out.emit('data', Buffer.isBuffer(script.stdout) ? script.stdout : Buffer.from(String(script.stdout)));
      }
      if (script.stderr !== undefined) {
        err.emit('data', Buffer.isBuffer(script.stderr) ? script.stderr : Buffer.from(String(script.stderr)));
      }
      child.exitCode = script.code === undefined ? 0 : script.code;
      child.signalCode = script.signal ?? null;
      child.emit('close');
    });
    return child;
  };
  return { spawn };
});

beforeEach(() => {
  h.calls.length = 0;
  h.script = {};
});

describe('listDevices failure honesty', () => {
  it('reports a non-zero `adb devices` instead of returning an empty list', async () => {
    h.script = { code: 1, stderr: 'adb server version does not match' };
    await expect(listDevices()).rejects.toMatchObject({ code: 'REMOTE_ERROR' });
  });

  it('reports a killed `adb devices` instead of returning an empty list', async () => {
    h.script = { code: null, signal: 'SIGKILL' };
    await expect(listDevices()).rejects.toMatchObject({ code: 'REMOTE_ERROR' });
  });

  it('maps a missing adb binary to CAPABILITY_UNAVAILABLE with the install hint', async () => {
    h.script = { spawnError: { message: 'spawn adb ENOENT', code: 'ENOENT' } };
    const err = await listDevices().catch((e: unknown) => e);
    expect(err).toMatchObject({ code: 'CAPABILITY_UNAVAILABLE' });
    expect((err as { hint?: string }).hint).toMatch(/platform-tools|CONTROL_MCP_ADB_PATH/);
  });

  it('still parses a healthy empty listing as zero devices', async () => {
    h.script = { code: 0, stdout: 'List of devices attached\n\n' };
    await expect(listDevices()).resolves.toEqual([]);
  });

  it('still parses a healthy listing with devices', async () => {
    h.script = { code: 0, stdout: 'List of devices attached\nemulator-5556 device product:sdk_g64 model:Fake model:Fake\n' };
    const devices = await listDevices();
    expect(devices).toHaveLength(1);
    expect(devices[0]!.serial).toBe('emulator-5556');
    expect(devices[0]!.state).toBe('device');
    expect(devices[0]!.model).toBe('Fake');
  });
});