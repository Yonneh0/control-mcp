import { describe, it, expect, vi } from 'vitest';
import { PowerOps, type PowerCycleRequest, type PowerCycleSnapshot, type PowerMode } from '../src/transports/powerops.js';
import type { WakeResult } from '../src/transports/netprobe.js';

// A power cycle is only honest if its vocabulary stays measured: the state machine
// must say SILENT and ANSWERED, never off or on, because ping silence is equally
// consistent with powered off, asleep, wedged mid-shutdown, or off-network. That is
// not a style rule here — a real box with 1,006,330 s of uptime sat behind a hung
// shutdown and answered nothing, and every "it's off" guess around it was wrong.
const MAC = 'AA-BB-CC-DD-EE-FF';
const ADDR = '192.0.2.11';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

interface Counters {
  issued: Array<{ kind: PowerMode; force: boolean }>;
  sends: number;
  probes: number;
}

function make(
  answer: (probe: number) => boolean,
  opts: { sendFails?: boolean; issueThrows?: string } = {},
): { ops: PowerOps; c: Counters; req: (over?: Partial<PowerCycleRequest>) => PowerCycleRequest } {
  const c: Counters = { issued: [], sends: 0, probes: 0 };
  const ops = new PowerOps({
    probe: async () => {
      c.probes += 1;
      return answer(c.probes);
    },
    send: async (): Promise<WakeResult[]> => {
      c.sends += 1;
      return [
        {
          sent: opts.sendFails !== true,
          target: MAC,
          broadcast: '192.0.2.255',
          port: 9,
          ...(opts.sendFails === true ? { detail: 'EPERM' } : {}),
        },
      ];
    },
  });
  const req = (over: Partial<PowerCycleRequest> = {}): PowerCycleRequest => ({
    id: 'bench',
    host: 'bench',
    address: ADDR,
    mac: MAC,
    mode: 'shutdown',
    wake: true,
    force: true,
    intervalMs: 250,
    offWindowMs: 1000,
    onWindowMs: 1000,
    issue: async (kind, force) => {
      c.issued.push({ kind, force });
      if (opts.issueThrows !== undefined) throw new Error(opts.issueThrows);
    },
    ...over,
  });
  return { ops, c, req };
}

async function settled(get: () => PowerCycleSnapshot | null, ms = 5000): Promise<PowerCycleSnapshot> {
  const started = Date.now();
  for (;;) {
    const s = get();
    if (s !== null && (s.phase === 'done' || s.phase === 'failed' || s.phase === 'stopped')) return s;
    if (Date.now() - started > ms) throw new Error(`cycle never settled: ${s === null ? 'no snapshot' : s.phase}`);
    await sleep(40);
  }
}

describe('PowerOps happy paths', () => {
  it('runs shutdown → silent → one magic packet → answered, and calls it DONE', async () => {
    // probe 1: up (pre-state). 2 and 3: the silent streak. 4: answering again.
    const { ops, c, req } = make((n) => n === 1 || n >= 4);
    const start = await ops.start(req());
    expect(start.duplicate).toBe(false);
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('done');
    expect(c.issued).toEqual([{ kind: 'shutdown', force: true }]);
    expect(c.sends).toBe(1);
    expect(s.silentAtMs).not.toBeNull();
    expect(s.wakeSentAtMs).not.toBeNull();
    expect(s.answeredAtMs).not.toBeNull();
    expect(s.verdict).toContain('DONE');
    expect(s.verdict).toMatch(/silent/);
    expect(s.verdict).toMatch(/answered at/);
    expect(s.events.length).toBeGreaterThanOrEqual(4);
  });

  it('reboot mode waits for the box to return without ever sending a packet', async () => {
    const { ops, c, req } = make((n) => n === 1 || n >= 4);
    await ops.start(req({ mode: 'reboot', wake: false, mac: undefined }));
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('done');
    expect(c.sends).toBe(0);
    expect(c.issued).toEqual([{ kind: 'reboot', force: true }]);
    expect(s.verdict).toMatch(/no wake packet involved/);
  });

  it('reboot mode never sends a wake packet even with wake:true and a known MAC', async () => {
    // Lead's field measurement (MSI, live): a real reboot completed on its own
    // schedule while the tracker sent a magic packet and then credited the
    // reply to it. A rebooting host is EXPECTED to answer without any wake;
    // sending a packet and calling the reply evidence invents causality the
    // state machine cannot see. The operator workaround (wake:false) must not
    // be required - the default has to get this right.
    const { ops, c, req } = make((n) => n === 1 || n >= 4);
    await ops.start(req({ mode: 'reboot', wake: true }));
    const s = await settled(() => ops.snapshot('bench'));
    expect(c.sends).toBe(0);
    expect(s.wakeSentAtMs).toBeNull();
    expect(s.phase).toBe('done');
    expect(s.wake).toBe(false); // snapshot reports the effective, normalized value
    expect(s.verdict).toMatch(/no wake packet involved/);
    expect(s.verdict).not.toMatch(/magic packet at/);
    expect(s.events.some((e) => /wake suppressed/.test(e.note))).toBe(true);
  });

  it('a shutdown wake verdict reports timing without inferring causality', async () => {
    // The packet precedes the answer; that is the whole measurement. A scheduled
    // power-on or a manual press looks identical from polling, so the verdict
    // must not claim the packet caused the reply.
    const { ops, req } = make((n) => n === 1 || n >= 4);
    await ops.start(req({ mode: 'shutdown', wake: true }));
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('done');
    expect(s.verdict).toMatch(/magic packet at/);
    expect(s.verdict).not.toMatch(/evidence the wake worked/);
    expect(s.verdict).toMatch(/temporal|not observable|causality/);
  });
});

describe('PowerOps measures silence, never power', () => {
  it('never writes off or on into a verdict or an event', async () => {
    const { ops, req } = make((n) => n === 1 || n >= 4);
    await ops.start(req());
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.verdict).not.toMatch(/powered off|turned on|is now on|booted into/i);
    for (const e of s.events) expect(e.note).not.toMatch(/powered off|turned on/i);
  });

  it('labels the silent transition as power-state-unmeasured', async () => {
    const { ops, req } = make((n) => n === 1 || n >= 4);
    await ops.start(req());
    const s = await settled(() => ops.snapshot('bench'));
    const silent = s.events.find((e) => e.note.startsWith('silent:'));
    expect(silent).toBeDefined();
    expect(silent?.note).toMatch(/power state NOT measured/);
  });
});

describe('PowerOps failures', () => {
  it('fails as STILL ANSWERING when the shutdown does not take effect, and sends no packet', async () => {
    const { ops, c, req } = make(() => true);
    await ops.start(req());
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('failed');
    expect(s.verdict).toMatch(/STILL ANSWERING/);
    expect(c.sends).toBe(0);
  });

  it('surfaces a refused shutdown command instead of waiting out the window', async () => {
    const { ops, c, req } = make(() => true, { issueThrows: 'A system shutdown is in progress.(1115)' });
    await ops.start(req());
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('failed');
    expect(s.error).toMatch(/1115/);
    expect(c.sends).toBe(0);
  });

  it('fails with the packet on the record when the box never answers again', async () => {
    const { ops, c, req } = make((n) => n === 1);
    await ops.start(req());
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('failed');
    expect(c.sends).toBe(1);
    expect(s.verdict).toMatch(/did not answer within/);
    expect(s.verdict).toMatch(/magic packet/);
    expect(s.verdict).toMatch(/consistent/);
  });

  it('fails loudly when no packet leaves this machine, rather than observing nothing', async () => {
    const { ops, req } = make((n) => n === 1, { sendFails: true });
    await ops.start(req());
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('failed');
    expect(s.verdict).toMatch(/no magic packet left this machine/);
    expect(s.verdict).toMatch(/EPERM/);
  });
});

describe('PowerOps guards', () => {
  it('does not stack a second shutdown while a cycle is running', async () => {
    const { ops, c, req } = make(() => true);
    await ops.start(req());
    const second = await ops.start(req());
    expect(second.duplicate).toBe(true);
    // The first cycle issues on its own timer; give it a tick, then prove the
    // refused second call contributed no second command.
    await sleep(400);
    expect(c.issued.length).toBe(1);
    ops.stop('bench');
  });

  it('skips the command entirely for a box that is already silent, and says why', async () => {
    const { ops, c, req } = make(() => false);
    await ops.start(req());
    await settled(() => ops.snapshot('bench'));
    expect(c.issued.length).toBe(0);
    const s = ops.snapshot('bench');
    expect(s?.events.some((e) => /skipping the shutdown/.test(e.note))).toBe(true);
    expect(s?.events.some((e) => /pre-state not measured/.test(e.note))).toBe(true);
  });

  it('stop() ends tracking and no further probes happen', async () => {
    const { ops, c, req } = make(() => true);
    await ops.start(req());
    await sleep(350);
    expect(ops.stop('bench')).toBe(true);
    const before = c.probes;
    await sleep(700);
    expect(c.probes).toBe(before);
    expect(ops.snapshot('bench')?.phase).toBe('stopped');
  });

  it('rejects a malformed MAC before issuing anything', async () => {
    const { ops, c, req } = make(() => true);
    await expect(ops.start(req({ mac: 'not-a-mac' }))).rejects.toMatchObject({ code: 'BAD_ARGS' });
    expect(c.issued.length).toBe(0);
  });
});

describe('POWEROPS-2: fast-reboot honesty in the off-window verdict', () => {
  it('reboot + address answering every poll: verdict claims nothing about the command', async () => {
    // A reboot that completes inside offWindowMs answers again, the silence
    // streak never fills, and the old verdict said "the command did not take
    // effect" - an unmeasured causal claim for a box that plainly rebooted.
    const { ops, req } = make(() => true);
    await ops.start(req({ mode: 'reboot', wake: false, mac: undefined }));
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.phase).toBe('failed');
    expect(s.verdict).not.toMatch(/did not take effect/i);
    expect(s.verdict).toMatch(/answered during the/i);
    expect(s.verdict).toMatch(/NOT observed/i);
  });

  it('shutdown + address answering every poll: the measured verdict stands', async () => {
    // Control: for a shutdown, an address that keeps answering really did not
    // go down - "did not take effect" is a measured statement there, and the
    // mode branch must not soften it.
    const { ops, req } = make(() => true);
    await ops.start(req({ mode: 'shutdown' }));
    const s = await settled(() => ops.snapshot('bench'));
    expect(s.verdict).toMatch(/did not take effect/i);
  });

  it('slow probes + short window: never claims "STILL ANSWERING" when nothing answered', async () => {
    // Probe latency exceeds the off-window: the branch fires with zero answers
    // and an unfilled streak. The old text claimed "probes answered, none
    // missed", which would fabricate observations. The first probe answers so
    // the cycle actually reaches the down-window (a silent pre-state skips the
    // command entirely).
    let probeCalls = 0;
    const ops = new PowerOps({
      probe: async () => {
        probeCalls += 1;
        if (probeCalls === 1) return true;
        await sleep(1100);
        return false;
      },
    });
    await ops.start({
      id: 'slow',
      host: 'slow',
      address: ADDR,
      mode: 'reboot',
      wake: false,
      force: true,
      intervalMs: 250,
      offWindowMs: 1000,
      onWindowMs: 1000,
      issue: async () => {},
    });
    const s = await settled(() => ops.snapshot('slow'));
    expect(s.verdict).not.toMatch(/STILL ANSWERING/i);
    expect(s.verdict).toMatch(/never answered/i);
  });
});

describe('POWEROPS post-await guards (POWEROPS-1 / POWEROPS-3)', () => {
  it('stop() during issue(): the cycle stays stopped and does not resurrect', async () => {
    // run() awaits state.issue(); a stop() landing on that await used to be
    // overwritten when the issue resolved: phase flipped back to waiting_down
    // and the aborted cycle kept probing, able to report DONE against stop()'s
    // own verdict.
    let releaseIssue: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      releaseIssue = resolve;
    });
    let probeCalls = 0;
    const ops = new PowerOps({
      probe: async () => {
        probeCalls += 1;
        return true;
      },
    });
    await ops.start({
      id: 'gate',
      host: 'gate',
      address: ADDR,
      mode: 'shutdown',
      wake: false,
      force: true,
      intervalMs: 250,
      offWindowMs: 1000,
      onWindowMs: 1000,
      issue: async () => {
        await gate;
      },
    });
    await sleep(150);
    // The cycle is blocked inside issue(); probe #1 (the pre-state) already ran.
    expect(probeCalls).toBe(1);
    expect(ops.stop('gate')).toBe(true);
    releaseIssue();
    await sleep(500); // > two intervals: a resurrected cycle would probe again here
    expect(ops.snapshot('gate')?.phase).toBe('stopped');
    expect(probeCalls).toBe(1);
  });

  it('dispose() during an in-flight probe: no further probe and no re-armed timer', async () => {
    // dispose() clears the map and the timers, but a step already suspended on
    // this.probe(...) used to resume into the answered branch and re-arm - the
    // cycle kept probing invisibly, contradicting "dispose() clears every
    // pending timer". The post-await identity check must stop it.
    const origSetTimeout = globalThis.setTimeout;
    let releaseSecondProbe: (value: boolean) => void = () => {};
    let probeCalls = 0;
    const ops = new PowerOps({
      probe: async () => {
        probeCalls += 1;
        if (probeCalls === 1) return true; // answering pre-state -> command issued
        return new Promise<boolean>((resolve) => {
          releaseSecondProbe = resolve;
        });
      },
    });
    await ops.start({
      id: 'disposed',
      host: 'disposed',
      address: ADDR,
      mode: 'shutdown',
      wake: false,
      force: true,
      intervalMs: 250,
      offWindowMs: 60000,
      onWindowMs: 60000,
      issue: async () => {},
    });
    await sleep(400);
    expect(probeCalls).toBe(2); // sitting inside the second probe when disposed
    const spy = vi.spyOn(globalThis, 'setTimeout');
    ops.dispose();
    releaseSecondProbe(true);
    // Wait past several intervals WITHOUT going through the spy: only the code
    // under test should arm a timer here.
    await new Promise<void>((resolve) => {
      origSetTimeout(resolve, 800);
    });
    expect(probeCalls).toBe(2); // nothing probed after dispose
    const reArmed = spy.mock.calls.filter(
      (call) => typeof call[1] === 'number' && (call[1] as number) <= 300,
    ).length;
    expect(reArmed).toBe(0); // no short-interval timer was armed post-dispose
    spy.mockRestore();
  });
});
