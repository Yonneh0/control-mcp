import { defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

// Fast-tier config: the default `vitest --run` project.
//
// Budget: scripts/check-test-budget.mjs fails the run above ~2s (default;
// override with VITEST_BUDGET_MS). History (measured, this repo): the suite
// was 39.5s with fileParallelism off; three changes brought it under 2s:
//   1. power.test.ts moved to fake timers (21.5s -> ~0.2s of test time);
//   2. real-process suites moved to test-integration/ (see
//      vitest.integration.config.ts + `pnpm test:integration`);
//   3. ssh.test.ts's live-host describe no longer awaits a probe to an
//      unreachable documentation address at collection time — that ~4s TCP
//      wait orphaned the file's scheduling and stalled the suite tail.
//      With no CONTROL_MCP_TEST_HOST it probes loopback port 9 (instant
//      RST) instead: same skip semantics, real probe() verdict, no wait.
//
// isolate stays ON deliberately. isolate:false measured ~0.1s faster but
// made wininput-enumeration / wininput-capability fail intermittently: they
// and rdp-tools-characterization each vi.mock('koffi') with different
// harnesses, and a shared module cache lets the first file's mock win the
// others (2 of 3 runs failed). Determinism beats 0.1s here.
export default defineConfig({
  resolve: {
    alias: {
      // The fast tier does no native FFI: this stub keeps module-load
      // semantics (msrdpex builds struct descriptors at import) and makes
      // any real koffi.load()/sizeof() use fail LOUDLY — such a test belongs
      // in test-integration/. Files that need koffi shapes mock it themselves.
      koffi: fileURLToPath(new URL('./test/helpers/koffi-stub.ts', import.meta.url)),
    },
  },
  test: {
    exclude: ['**/node_modules/**', 'build/**', 'test-integration/**'],
    testTimeout: 120000,
    hookTimeout: 120000,
  },
});