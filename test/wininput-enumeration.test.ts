// listWindows field mapping under a stubbed user32. Two Win32 facts the stub
// models exactly: GetWindowTextW/GetClassNameW return the number of characters
// copied EXCLUDING the NUL terminator, and GetWindowThreadProcessId signals
// failure by returning 0 (leaving the pid out-param untouched). Both were
// previously mishandled: the (len-1)*2 read dropped every title's last
// character, and an unreadable pid was reported as 0 — a measured value the
// code never measured.
import { describe, it, expect, vi, afterEach } from 'vitest';

const h = vi.hoisted(() => {
  const state = { title: 'Notepad', className: 'Notepad_class', tid: 4242, pid: 777 };
  const koffi = {
    load: () => ({
      func: (proto: string) => {
        if (proto.startsWith('bool EnumWindows')) {
          return (cb: (hwnd: bigint, userData: bigint) => boolean) => {
            cb(0x1234n, 0n);
            return true;
          };
        }
        if (proto.startsWith('bool IsWindowVisible')) return () => true;
        if (proto.startsWith('bool IsWindowEnabled')) return () => true;
        if (proto.startsWith('int32 GetWindowRect')) {
          return (_hwnd: bigint, rect: Buffer) => {
            rect.writeInt32LE(10, 0);
            rect.writeInt32LE(20, 4);
            rect.writeInt32LE(110, 8);
            rect.writeInt32LE(220, 12);
            return 1;
          };
        }
        if (proto.startsWith('int32 GetWindowTextW')) {
          return (_hwnd: bigint, buf: Buffer) => {
            if (state.title) buf.write(state.title, 0, 'utf16le');
            return state.title.length;
          };
        }
        if (proto.startsWith('int32 GetClassNameW')) {
          return (_hwnd: bigint, buf: Buffer) => {
            if (state.className) buf.write(state.className, 0, 'utf16le');
            return state.className.length;
          };
        }
        if (proto.startsWith('uint32_t GetWindowThreadProcessId')) {
          return (_hwnd: bigint, pidBuf: Buffer) => {
            if (state.tid !== 0) pidBuf.writeUInt32LE(state.pid, 0);
            return state.tid;
          };
        }
        // ensureLoaded binds every export at load time; listWindows only
        // exercises the ones above, so the rest get inert stubs. Unknown
        // prototypes still throw — the mock stays strict.
        if (proto.startsWith('void* FindWindowW')) return () => 0n;
        if (proto.startsWith('bool ShowWindow')) return () => true;
        if (proto.startsWith('bool BringWindowToTop')) return () => true;
        if (proto.startsWith('bool SetForegroundWindow')) return () => true;
        if (proto.startsWith('bool PostMessageW')) return () => true;
        throw new Error(`unexpected prototype: ${proto}`);
      },
    }),
    pointer: (p: unknown) => p,
    proto: (_name: string, _ret: string, _args: string[]) => ({}),
    register: (fn: unknown) => fn,
    unregister: () => {},
  };
  return { state, koffi };
});

vi.mock('koffi', () => ({ default: h.koffi }));

import { listWindows } from '../src/transports/wininput.js';

describe('listWindows field mapping (stubbed user32)', () => {
  afterEach(() => {
    h.state.title = 'Notepad';
    h.state.className = 'Notepad_class';
    h.state.tid = 4242;
    h.state.pid = 777;
  });

  it('maps geometry, visibility and enabled state', () => {
    const [w] = listWindows();
    expect(w.hwnd).toBe(0x1234);
    expect(w.x).toBe(10);
    expect(w.y).toBe(20);
    expect(w.width).toBe(100);
    expect(w.height).toBe(200);
    expect(w.visible).toBe(true);
    expect(w.enabled).toBe(true);
  });

  it('keeps every character of a multi-character title and class name', () => {
    h.state.title = 'abc';
    h.state.className = 'Cls';
    const [w] = listWindows();
    expect(w.title).toBe('abc');
    expect(w.className).toBe('Cls');
  });

  it('keeps a one-character title instead of dropping it', () => {
    h.state.title = 'a';
    expect(listWindows()[0].title).toBe('a');
  });

  it('reports the pid when GetWindowThreadProcessId succeeds', () => {
    expect(listWindows()[0].pid).toBe(777);
  });

  it('reports pid as null when GetWindowThreadProcessId fails (returns 0)', () => {
    h.state.tid = 0;
    expect(listWindows()[0].pid).toBeNull();
  });
});