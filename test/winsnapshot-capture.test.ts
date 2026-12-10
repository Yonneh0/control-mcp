// captureWindow under a stubbed FFI loader: the scanline contract (a partially
// converted frame is refused, never silently trimmed), the zero-scanline path,
// and the missing-GUI-library shape. Same injection pattern as the keygen retry
// (C1): an optional loader argument, so production behaviour — koffi.load on
// first use, cached in the module-level `api` — is untouched. The injected path
// builds a fresh api per call, so these tests never pollute the cache.
import { describe, it, expect } from 'vitest';
import { captureWindow } from '../src/transports/winsnapshot.js';
import { ControlError } from '../src/errors.js';

// A 100x50 window at (10,20): matches what the stub's GetWindowRect reports.
const RECT = { left: 10, top: 20, right: 110, bottom: 70 };
const HEIGHT = RECT.bottom - RECT.top; // 50

function fakeLoader(opts: { getDIBits?: () => number; failDll?: string } = {}) {
  return (dll: string) => {
    if (dll === opts.failDll) throw new Error(`simulated: ${dll} not found`);
    return {
      func: (proto: string) => {
        if (proto.startsWith('int32 GetWindowRect')) {
          return (_hwnd: unknown, rect: Buffer) => {
            rect.writeInt32LE(RECT.left, 0);
            rect.writeInt32LE(RECT.top, 4);
            rect.writeInt32LE(RECT.right, 8);
            rect.writeInt32LE(RECT.bottom, 12);
            return 1;
          };
        }
        if (proto.startsWith('bool PrintWindow')) return () => 1;
        if (proto.startsWith('void* CreateCompatibleDC')) return () => 0x11n;
        if (proto.startsWith('void* CreateCompatibleBitmap')) return () => 0x22n;
        if (proto.startsWith('void* SelectObject')) return () => 0n;
        if (proto.startsWith('int32 DeleteObject')) return () => 1;
        if (proto.startsWith('int32 DeleteDC')) return () => 1;
        if (proto.startsWith('int32 GetDIBits')) return () => (opts.getDIBits ? opts.getDIBits() : HEIGHT);
        throw new Error(`unexpected prototype: ${proto}`);
      },
    };
  };
}

function captureErr(fn: () => unknown): ControlError {
  try {
    fn();
  } catch (caught) {
    if (caught instanceof ControlError) return caught;
    throw caught;
  }
  throw new Error('expected a ControlError');
}

describe('captureWindow (stubbed loader)', () => {
  it('refuses a partially converted frame instead of trimming it', () => {
    const err = captureErr(() => captureWindow(1234, fakeLoader({ getDIBits: () => HEIGHT - 1 })));
    expect(err.code).toBe('REMOTE_ERROR');
    expect(err.message).toContain(`${HEIGHT - 1} of ${HEIGHT} scanlines`);
    expect(err.hint).toBeTruthy();
  });

  it('returns the full frame when every scanline converts', () => {
    const shot = captureWindow(1234, fakeLoader());
    expect(shot.width).toBe(RECT.right - RECT.left);
    expect(shot.height).toBe(HEIGHT);
    expect(shot.step).toBe(4);
    expect(shot.bgra.length).toBe((RECT.right - RECT.left) * HEIGHT * 4);
  });

  it('still refuses a zero-scanline capture', () => {
    const err = captureErr(() => captureWindow(1234, fakeLoader({ getDIBits: () => 0 })));
    expect(err.code).toBe('REMOTE_ERROR');
    expect(err.message).toContain('GetDIBits failed');
  });

  it('reports missing GUI libraries as CAPABILITY_UNAVAILABLE naming them', () => {
    const err = captureErr(() => captureWindow(1234, fakeLoader({ failDll: 'gdi32.dll' })));
    expect(err.code).toBe('CAPABILITY_UNAVAILABLE');
    expect(err.message).toContain('gdi32.dll');
    expect(err.hint).toContain('user32.dll');
    expect(err.hint).toContain('gdi32.dll');
  });
});