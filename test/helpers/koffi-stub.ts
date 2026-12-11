// koffi stub for the fast test tier.
//
// The real koffi binding loads at import (koffi's own native module), and
// registry.ts pulls it in transitively via msrdpex/wininput/winsnapshot — so
// every test file that imports the registry paid that cost. The fast tier has
// no business touching FFI: the unit tests that exercise those modules mock
// koffi themselves (vi.mock('koffi', ...)), and the capability paths refuse
// before any native call. This stub keeps module-load semantics (the only
// module-scope koffi use in src is koffi.struct/koffi.array descriptor
// creation in msrdpex.ts) while making any ACTUAL native use loud:
//
//   * koffi.load() throws — a test that reaches real FFI on the fast tier is
//     a tier-placement bug, and it must fail loudly, not silently pass.
//   * descriptor builders (struct/array/pointer/proto/typeof/...) return
//     inert tagged objects, which is all descriptor creation needs.
//
// The integration tier does NOT use this stub. If a future fast-tier test
// genuinely needs koffi behavior, it belongs in test-integration/.
const descriptor = (kind: string, arg: unknown): Record<string, unknown> => ({
  __koffiStub: kind,
  arg: typeof arg === 'string' ? arg : String(arg),
});

const handlers: Record<string, (arg: unknown) => unknown> = {
  load: (name) => {
    throw new Error(
      `koffi stub: load(${String(name)}) reached — real FFI is not available on the ` +
        `fast test tier; this test belongs in test-integration/ (see test/helpers/koffi-stub.ts)`,
    );
  },
  sizeof: () => {
    throw new Error(
      'koffi stub: sizeof() reached — real FFI is not available on the fast test tier; ' +
        'this test belongs in test-integration/ (see test/helpers/koffi-stub.ts)',
    );
  },
};

const koffi = new Proxy({} as Record<string, unknown>, {
  get(_target, prop: string) {
    const handler = handlers[prop];
    if (handler) return handler;
    // struct/array/pointer/proto/typeof/... all behave as descriptor builders.
    return (...args: unknown[]) => descriptor(prop, args[0]);
  },
});

export default koffi;