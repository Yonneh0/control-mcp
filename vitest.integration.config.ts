import { defineConfig } from 'vitest/config';

// Integration-tier config: the tests that earn their keep by touching real
// things — real SSH server processes, real keygen binaries, real wall-clock
// measurements, real spawned shells. Run with `pnpm test:integration`. These
// are NOT part of the fast inner loop and are not covered by the <1.5s budget
// guard (see scripts/check-test-budget.mjs and AGENTS.md).
export default defineConfig({
  test: {
    include: ['test-integration/**/*.test.ts'],
    exclude: ['**/node_modules/**', 'build/**'],
    testTimeout: 120000,
    hookTimeout: 120000,
  },
});