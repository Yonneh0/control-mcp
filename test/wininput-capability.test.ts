// The absent-DLL path: koffi.load throwing (no user32.dll, or a host without
// the Windows GUI subsystem) must surface as CAPABILITY_UNAVAILABLE naming the
// library and the GUI requirement — not a raw loader error. vi.mock stands in
// for the DLL's absence; no production seam is needed because ensureLoaded is
// module-private and every export reaches it.
import { describe, it, expect, vi } from 'vitest';

const h = vi.hoisted(() => ({
  koffi: {
    load: (_dll: string): never => {
      throw new Error('simulated: user32.dll not found');
    },
    pointer: (p: unknown) => p,
    proto: (_name: string, _ret: string, _args: string[]) => ({}),
    register: (fn: unknown) => fn,
    unregister: () => {},
  },
}));

vi.mock('koffi', () => ({ default: h.koffi }));

import { listWindows, findWindow } from '../src/transports/wininput.js';
import { ControlError } from '../src/errors.js';

function capabilityErr(fn: () => unknown): ControlError {
  try {
    fn();
  } catch (caught) {
    if (caught instanceof ControlError) return caught;
    throw caught;
  }
  throw new Error('expected a ControlError');
}

describe('wininput capability failure shape (stubbed missing user32.dll)', () => {
  it('listWindows reports CAPABILITY_UNAVAILABLE naming the DLL and the GUI requirement', () => {
    const err = capabilityErr(() => listWindows());
    expect(err.code).toBe('CAPABILITY_UNAVAILABLE');
    expect(err.message).toContain('user32.dll');
    expect(err.hint).toContain('user32.dll');
    expect(err.hint?.toLowerCase()).toContain('windows');
  });

  it('findWindow shares the same ensureLoaded failure shape', () => {
    const err = capabilityErr(() => findWindow({ title: 'x' }));
    expect(err.code).toBe('CAPABILITY_UNAVAILABLE');
    expect(err.message).toContain('user32.dll');
  });
});