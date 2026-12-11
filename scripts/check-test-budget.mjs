// check-test-budget.mjs — budget guard for the fast test tier.
//
// Runs the default vitest project exactly once (both reporters: the human
// table AND the JSON file this script parses), then fails if the measured run
// exceeded BUDGET_MS (default 1200; override with VITEST_BUDGET_MS). The
// budget exists because the inner loop is the product: a suite nobody wants to
// run gets run never. Measured floor on the reference box is ~0.95-1.0s
// (vitest startup + the heaviest fixture-churn files), so 1200 leaves ~20%
// headroom for noise without letting a regression slide. Tests that need real
// processes or real clocks belong in test-integration/ (`pnpm test:integration`),
// which this guard deliberately does not measure.
//
// Wall time is measured from the JSON reporter's per-file startTime/endTime
// span (the same quantity vitest's own Duration line reports, minus CLI
// startup). Vitest's own exit code is propagated first: a red suite stays red
// regardless of the clock.
import { spawn } from 'node:child_process';
import { existsSync, readFileSync, rmSync } from 'node:fs';

const BUDGET_MS = Number(process.env.VITEST_BUDGET_MS ?? 1200);
const JSON_OUT = '.vitest-budget.json';

rmSync(JSON_OUT, { force: true });
const child = spawn(
  process.execPath,
  [
    'node_modules/vitest/vitest.mjs',
    '--run',
    '--reporter=default',
    '--reporter=json',
    `--outputFile.json=${JSON_OUT}`,
  ],
  { stdio: 'inherit', env: { ...process.env, CONTROL_MCP_DISABLE_MAIN: '1' } },
);
const vitestCode = await new Promise((resolve) => {
  child.on('exit', (code) => resolve(code));
});

if (vitestCode !== 0) {
  process.exit(vitestCode ?? 1);
}

if (!existsSync(JSON_OUT)) {
  console.error('[budget] vitest exited 0 but produced no JSON report — cannot verify the budget.');
  process.exit(1);
}

const report = JSON.parse(readFileSync(JSON_OUT, 'utf8'));
const times = report.testResults
  .flatMap((r) => [r.startTime, r.endTime])
  .filter((t) => typeof t === 'number' && Number.isFinite(t));
rmSync(JSON_OUT, { force: true });

if (times.length === 0) {
  console.error('[budget] no timed test results in the JSON report — cannot verify the budget.');
  process.exit(1);
}

const wallMs = Math.max(...times) - Math.min(...times);
console.log(`[budget] fast-tier wall: ${wallMs} ms (budget ${BUDGET_MS} ms)`);
if (wallMs > BUDGET_MS) {
  console.error(
    `[budget] BUDGET EXCEEDED: ${wallMs} ms > ${BUDGET_MS} ms. The fast tier is for ` +
      `sub-second feedback. Suspects, in order: a test that grew a real-clock wait ` +
      `(fake it with vi.useFakeTimers + advanceTimersByTimeAsync), a new subprocess ` +
      `spawn (it belongs in test-integration/), or a heavy new import in a hot path ` +
      `(alias/stub it for the fast tier).`,
  );
  process.exit(1);
}