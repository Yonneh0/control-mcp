// rdp-tools-characterization.test.ts — POST-MERGE form: the same 17 pins as
// the pre-merge characterization (characterization-premerge/rdp-tools-
// characterization.ts, committed first and green against the pre-merge tree),
// re-dispatched through the single merged `rdp_input` tool. Deltas vs the
// pre-merge form, disclosed:
//   * dispatch: tools.get('rdp_screenshot'|'rdp_click'|'rdp_key'|'rdp_type')
//     .cb({...}) -> tools.get('rdp_input').cb({ args: { action: ... } });
//     rdp_connect is unchanged (it stayed the control plane).
//   * one user-facing string was retargeted off the dead tool names: the
//     unknown-key refusal's hint now reads "for printable text use the type
//     action; the key action is for control keys and named hotkeys; ...".
// Everything else — payloads, the three distinct BAD_ARGS window texts, the
// recorded-hwnd precedence, the inProcessLimitation/note disclosure strings
// (pinned byte-identically), and the requireAbsolute/overwrite guard ordering
// — is pinned identical to pre-merge. Test titles are kept (the shell
// precedent). Registry-level coverage for these five was ZERO before this
// unit — only rdpex-nullguard pinned one connect() guard. The lead's standing
// requirements for this merge are pinned here verbatim:
//   * inProcessLimitation / note survive the merge byte-identically (they ARE
//     the "this server cannot open a scripted RDP session in-process"
//     disclosure),
//   * the three distinct BAD_ARGS texts for the zero / multiple / no-rdp-config
//     window cases stay distinguishable (operator-facing difference between
//     "open your session", "you have two — pick one", and "declared nowhere"),
//   * the recorded hwnd wins over the machine-wide class scan,
//   * dangling-hwnd revalidation stays where it lives (the FFI consumers) —
//     nothing in this file may move it into rdpWindowHwnd.
import { describe, it, expect, beforeEach, afterEach, vi } from 'vitest';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';
import type { ControlConfig } from '../src/config/schema.js';
import { DLL_PATH_DEFAULT } from '../src/transports/msrdpex.js';

// koffi metadata fakes for the fast tier. The fast config aliases koffi to a
// stub whose load()/sizeof() throw loudly (real FFI belongs in test-integration),
// but the REAL msrdpex.connect runs here and sizes its GUID buffer through
// koffi.sizeof before the mocked DllGetClassObject is ever reached. This mock
// supplies exactly the metadata surface that path touches — nothing else:
// every DLL seam is mocked below, so load() staying a loud throw is the point.
// sizeof()=16 matches MsRdpEx_GUID's real wire size (a GUID); the tests never
// assert on buffer sizing, only on what the folded error and disclosures say.
const koffiMeta = vi.hoisted(() => ({
  struct: (name: string, fields: unknown) => ({ __koffi: 'struct', name, fields }),
  array: (type: string, n: number) => ({ __koffi: 'array', type, n }),
  sizeof: () => 16,
  encode: () => undefined,
  decode: () => 0n,
  proto: () => ({ __koffi: 'proto' }),
  load: () => {
    throw new Error('koffi.load must not be reached — every DLL seam is mocked in this file');
  },
}));
vi.mock('koffi', () => ({ default: koffiMeta }));

// --- transport seams -------------------------------------------------------
// wininput: keep the real VK table (spread), stub the five window functions.
const win = vi.hoisted(() => ({
  findAllWindows: vi.fn(),
  mouseClick: vi.fn(),
  keyPress: vi.fn(),
  hotkey: vi.fn(),
  typeText: vi.fn(),
}));
vi.mock('../src/transports/wininput.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/wininput.js')>();
  return {
    ...orig,
    findAllWindows: win.findAllWindows,
    mouseClick: win.mouseClick,
    keyPress: win.keyPress,
    hotkey: win.hotkey,
    typeText: win.typeText,
  };
});

// winsnapshot: captureWindowPng returns a fixed buffer; the write path is
// registry-side (writeFileSync) and runs for real.
const snap = vi.hoisted(() => ({ captureWindowPng: vi.fn() }));
vi.mock('../src/transports/winsnapshot.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/winsnapshot.js')>();
  return { ...orig, captureWindowPng: snap.captureWindowPng };
});

// msrdpex: only the DLL/COM seams are stubbed — RdpSessionManager itself
// (registry.ts) runs for real, including its honest connected=false paths.
// mode 'fail' reproduces the acceptance-box HRESULT; mode 'hwnd' walks the
// full create -> GetInputWindow path so a host ends up with a recorded hwnd
// (the "control created with an input window, but no live session" state).
const msrdp = vi.hoisted(() => ({ mode: 'fail' as 'fail' | 'hwnd' }));
vi.mock('../src/transports/msrdpex.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/msrdpex.js')>();
  const fake = (ptr: bigint) => ({
    ptr,
    vtbl: 0n,
    slot: () => () => 0,
    release: () => {},
    queryInterface: () => {
      throw new Error('queryInterface must not be reached in the characterization');
    },
  });
  return {
    ...orig,
    loadOle32: () => ({ CoInitializeEx: () => 0, CoUninitialize: () => {} }),
    loadMsRdpEx: () =>
      msrdp.mode === 'fail'
        ? { DllGetClassObject: () => 0x80040111 }
        : {
            DllGetClassObject: (_rclsid: Buffer, _riid: Buffer, ppvOut: Buffer) => {
              ppvOut.writeBigUInt64LE(0x1234n);
              return 0;
            },
            Instance_GetInputWindow: (_instance: unknown, hwndOut: Buffer) => {
              hwndOut.writeBigUInt64LE(0xabcdn);
              return 0;
            },
          },
    wrapCom: (ptr: bigint) => fake(ptr),
    createInstanceViaFactory: () => fake(0x5678n),
  };
});

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

// rdpbox is declared in the config WITH rdp (so rdpWindowHwnd may fall through
// to the class scan); plainbox exists only in the sticky store, which pins the
// fact that the rdp-capability lookup reads cfg.hosts, not the store.
const CFG = {
  hosts: [
    {
      name: 'rdpbox',
      address: '192.0.2.90',
      os: 'windows',
      ssh: { user: 'op' },
      rdp: { user: 'op' },
      alternateAddresses: [],
      capabilities: { rdp: true },
    },
  ],
  // The real schema prefaults safety; the fixture must carry it too.
  safety: { refuseSelfSevering: true },
} as unknown as ControlConfig;

const DISCLOSURE_LIMITATION =
  'in-process MsRdpEx hosting cannot hold an RDP session on this machine; open an RDP window on the control host (e.g. mstsc) and the rdp_* tools act on that window';
const DISCLOSURE_NO_SESSION =
  'No live session: this server cannot open a scripted RDP session in-process on this host. To drive a desktop, open an RDP window on the control machine first (e.g. mstsc); then the rdp_* tools act on that window. disconnect only clears our recorded state (MsRdpEx exports no terminate API).';
const NO_WINDOW_TEXT =
  'no RDP window to act on: no "AxHostWindow" window is open and rdp_connect has not recorded an hwnd for this host. Run rdp_connect first, and host_status to see whether RDP is refused by policy.';
const MULTI_WINDOW_TEXT =
  '2 RDP windows are open and none is recorded for host "rdpbox"; rdp_* tools refuse to guess which session to drive. Connect through this server (rdp_connect) so the window handle is tracked per host.';
const NO_RDP_CONFIG_TEXT =
  'no RDP window for host "plainbox": it has no rdp configured and rdp_connect recorded nothing. Run host_status to see whether RDP is refused by policy.';

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

// Post-merge dispatch: the input quartet (screenshot/click/key/type) lives
// under rdp_input's action union; rdp_connect is unchanged.
const input = (action: string, args: Record<string, unknown>) =>
  tools.get('rdp_input')!.cb({ args: { action, ...args } });

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-rdpchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  msrdp.mode = 'fail';
  win.findAllWindows.mockReset();
  win.mouseClick.mockReset();
  win.keyPress.mockReset();
  win.hotkey.mockReset();
  win.typeText.mockReset();
  snap.captureWindowPng.mockReset();
  tools = new Map();
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async () => {
      throw new Error('no ssh transport in the rdp characterization');
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, CFG, sshStub);
  await tools.get('host_remember')!.cb({ name: 'rdpbox', address: '192.0.2.90', os: 'windows', user: 'op' });
  await tools.get('host_remember')!.cb({ name: 'plainbox', address: '192.0.2.91', os: 'windows', user: 'op' });
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

describe('rdp_connect characterization', () => {
  it('status on a never-attempted host reports the fresh state and the in-process disclosure verbatim', async () => {
    const r = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'status' });
    expect(r.isError).toBeUndefined();
    expect(sc(r).state).toEqual({
      host: 'rdpbox',
      attempted: false,
      connected: false,
      hwnd: null,
      lastError: 'no connect has been attempted for this host',
      updatedAt: 0,
    });
    expect(text(r)).toBe('rdp rdpbox: connected=false attempted=false lastError=no connect has been attempted for this host');
    // The disclosure strings ARE the contract: pinned byte-identically.
    expect(sc(r).inProcessLimitation).toBe(DISCLOSURE_LIMITATION);
    expect(sc(r).note).toBe(DISCLOSURE_NO_SESSION);
  });

  it('connect folds a failed control creation into lastError and never claims a session', async () => {
    const r = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'connect' });
    expect(r.isError).toBeUndefined();
    const st = sc(r).state as Record<string, unknown>;
    expect(st).toMatchObject({ host: 'rdpbox', attempted: true, connected: false, hwnd: null });
    expect(String(st.lastError)).toContain('MsRdpEx connect failed');
    expect(String(st.lastError)).toContain(DLL_PATH_DEFAULT);
    expect(String(st.lastError)).toContain('0x80040111');
    expect(text(r)).toContain('connected=false attempted=true');
    expect(text(r)).toContain('lastError=MsRdpEx connect failed');
    expect(sc(r).inProcessLimitation).toBe(DISCLOSURE_LIMITATION);
    expect(sc(r).note).toBe(DISCLOSURE_NO_SESSION);
  });

  it('disconnect clears the attempt and records no error', async () => {
    await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'connect' });
    const r = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'disconnect' });
    expect(sc(r).state).toEqual({
      host: 'rdpbox',
      attempted: false,
      connected: false,
      hwnd: null,
      lastError: null,
      updatedAt: expect.any(Number),
    });
    expect(text(r)).toBe('rdp rdpbox: connected=false attempted=false (no error recorded)');
    expect(sc(r).note).toBe(DISCLOSURE_NO_SESSION);
  });
});

describe('rdp_screenshot characterization', () => {
  it('refuses a relative outputPath as BAD_ARGS before any window work', async () => {
    const r = await input('screenshot', { host: 'rdpbox', outputPath: 'rel.png' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('outputPath must be an absolute local path');
    expect(sc(r).detail).toEqual({ outputPath: 'rel.png' });
    expect(sc(r).hint).toBeTruthy();
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
  });

  it('refuses an existing destination without overwrite and leaves the bytes untouched', async () => {
    const target = join(dir, 'shot.png');
    writeFileSync(target, 'PRE-EXISTING');
    const r = await input('screenshot', { host: 'rdpbox', outputPath: target });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(String(sc(r).message)).toContain('overwrite:true');
    expect(sc(r).detail).toEqual({ outputPath: target });
    expect(sc(r).hint).toBeTruthy();
    // The guard fires BEFORE hwnd resolution: no window work at all.
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
    expect(readFileSync(target, 'utf8')).toBe('PRE-EXISTING');
  });

  it('reports the zero-window case with the run-rdp_connect-first text and writes nothing', async () => {
    win.findAllWindows.mockReturnValue([]);
    const out = join(dir, 'never.png');
    const r = await input('screenshot', { host: 'rdpbox', outputPath: out });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(NO_WINDOW_TEXT);
    expect(sc(r).detail).toEqual({ host: 'rdpbox' });
    expect(sc(r).hint).toBeTruthy();
    expect(win.findAllWindows).toHaveBeenCalledWith({ className: 'AxHostWindow' });
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
    expect(existsSync(out)).toBe(false);
  });

  it('names the candidate count and refuses to guess when several windows match', async () => {
    win.findAllWindows.mockReturnValue([101, 202]);
    const r = await input('screenshot', { host: 'rdpbox', outputPath: join(dir, 'never.png') });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(MULTI_WINDOW_TEXT);
    expect(sc(r).detail).toEqual({ host: 'rdpbox', candidates: [101, 202] });
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
  });

  it('reports the no-rdp-config refusal for a host the config never declared', async () => {
    // plainbox lives only in the sticky store: the capability lookup reads
    // cfg.hosts, so the class scan must never run for it.
    win.findAllWindows.mockReturnValue([999]);
    const r = await input('screenshot', { host: 'plainbox', outputPath: join(dir, 'never.png') });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe(NO_RDP_CONFIG_TEXT);
    expect(sc(r).detail).toEqual({ host: 'plainbox' });
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(snap.captureWindowPng).not.toHaveBeenCalled();
  });

  it('writes the single matching window and reports the measured byte count', async () => {
    win.findAllWindows.mockReturnValue([303]);
    const png = Buffer.from('PNGDATA');
    snap.captureWindowPng.mockReturnValue(png);
    const out = join(dir, 'ok.png');
    const r = await input('screenshot', { host: 'rdpbox', outputPath: out });
    expect(r.isError).toBeUndefined();
    expect(text(r)).toBe(`wrote ${png.length} bytes of PNG to ${out} (window 303)`);
    expect(sc(r)).toEqual({ host: 'rdpbox', outputPath: out, hwnd: 303, bytes: png.length });
    expect(snap.captureWindowPng).toHaveBeenCalledWith(303);
    expect(readFileSync(out)).toEqual(png);
  });
});

describe('rdp_click characterization', () => {
  it('prefers the hwnd rdp_connect recorded for the host over the class scan', async () => {
    msrdp.mode = 'hwnd';
    const conn = await tools.get('rdp_connect')!.cb({ host: 'rdpbox', action: 'connect' });
    expect((sc(conn).state as { hwnd: number }).hwnd).toBe(0xabcd);
    win.findAllWindows.mockReset();
    // Direct-cb dispatch bypasses zod defaults, so the defaulted fields are
    // passed explicitly — exactly what the SDK would hand the handler.
    const r = await input('click', { host: 'rdpbox', x: 10, y: 20, button: 'left', doubleClick: false });
    expect(r.isError).toBeUndefined();
    expect(win.mouseClick).toHaveBeenCalledWith(0xabcd, 10, 20, 'left', false);
    // Recorded hwnd short-circuits the machine-wide lookup entirely.
    expect(win.findAllWindows).not.toHaveBeenCalled();
    expect(text(r)).toBe('clicked left at 10,20 on window 43981');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 0xabcd, x: 10, y: 20, button: 'left', doubleClick: false });
  });

  it('passes button and doubleClick through on the class-scan path', async () => {
    win.findAllWindows.mockReturnValue([505]);
    const r = await input('click', { host: 'rdpbox', x: 1, y: 2, button: 'right', doubleClick: true });
    expect(win.mouseClick).toHaveBeenCalledWith(505, 1, 2, 'right', true);
    expect(text(r)).toBe('clicked right at 1,2 on window 505');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 505, x: 1, y: 2, button: 'right', doubleClick: true });
  });
});

describe('rdp_key characterization', () => {
  it('maps a VK name case-insensitively and sends a plain keyPress', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', key: 'enter', modifiers: [] });
    expect(win.keyPress).toHaveBeenCalledWith(606, 0x0d);
    expect(win.hotkey).not.toHaveBeenCalled();
    expect(text(r)).toBe('key enter sent to window 606');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 606, code: 0x0d, modifiers: [] });
  });

  it('sends the modifier list as a hotkey when modifiers are present', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', key: 's', modifiers: ['ctrl', 'shift'] });
    expect(win.hotkey).toHaveBeenCalledWith(606, ['ctrl', 'shift'], 0x53);
    expect(win.keyPress).not.toHaveBeenCalled();
    expect(text(r)).toBe('key s sent to window 606');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 606, code: 0x53, modifiers: ['ctrl', 'shift'] });
  });

  it('accepts a raw vk number and labels it in the text', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', vk: 42, modifiers: [] });
    expect(win.keyPress).toHaveBeenCalledWith(606, 42);
    expect(text(r)).toBe('key vk 42 sent to window 606');
    expect(sc(r)).toMatchObject({ code: 42 });
  });

  it('refuses an unknown key name with the rdp_type pointer as its hint', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox', key: 'nope' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(String(sc(r).message)).toContain('unknown key name: nope.');
    expect(String(sc(r).message)).toContain('Valid names include');
    expect(sc(r).detail).toEqual({ key: 'nope' });
    expect(sc(r).hint).toBe('for printable text use the type action; the key action is for control keys and named hotkeys; vk accepts the raw virtual-key code');
    expect(win.keyPress).not.toHaveBeenCalled();
  });

  it('refuses when neither a key name nor a vk number is given', async () => {
    win.findAllWindows.mockReturnValue([606]);
    const r = await input('key', { host: 'rdpbox' });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(sc(r).message).toBe('give key (a VK name like ENTER) or vk (a number)');
    expect(win.keyPress).not.toHaveBeenCalled();
  });
});

describe('rdp_type characterization', () => {
  it('types through WM_CHAR and reports the measured character count', async () => {
    win.findAllWindows.mockReturnValue([707]);
    const r = await input('type', { host: 'rdpbox', text: 'hello rdp' });
    expect(r.isError).toBeUndefined();
    expect(win.typeText).toHaveBeenCalledWith(707, 'hello rdp');
    expect(text(r)).toBe('typed 9 chars to window 707');
    expect(sc(r)).toEqual({ host: 'rdpbox', hwnd: 707, text: 'hello rdp' });
  });
});