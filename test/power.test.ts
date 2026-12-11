// power.test.ts — the power/WoL module's one test file: the PowerOps state
// machine, the wake watch, the WoL-summary honesty pins, and the merged
// host_power tool surface. Merged from power-cycle / wake-watch /
// wake-report-honesty / host-power-shape; every case title preserved verbatim.
// Constants shared by literal identity (MAC / ADDR / sleep) are defined once,
// in power-cycle's block; wake-watch's divergent make/settled helpers are
// renamed makeWatch/settledWatch (signatures differ; no behavioral change).
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { PowerOps, type PowerCycleRequest, type PowerCycleSnapshot, type PowerMode } from '../src/transports/powerops.js';
import { WakeWatch, wakeWatchText } from '../src/transports/wakewatch.js';
import { unreachableSshNote, wolSummary, type WakeResult } from '../src/transports/netprobe.js';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

// A power cycle is only honest if its vocabulary stays measured: the state machine
// must say SILENT and ANSWERED, never off or on, because ping silence is equally
// consistent with powered off, asleep, wedged mid-shutdown, or off-network. That is
// not a style rule here — a real box with 1,006,330 s of uptime sat behind a hung
// shutdown and answered nothing, and every "it's off" guess around it was wrong.
const MAC = 'AA-BB-CC-DD-EE-FF';
const ADDR = '192.0.2.11';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// Clock discipline (suite-speed work): every test in this file runs under
// vi.useFakeTimers(). The state machines under test advance on setTimeout;
// the tests drive THOSE timers across the same windows the real-clock version
// waited out (off-window, on-window, probe intervals, watch timeouts) — via
// vi.advanceTimersByTimeAsync, which fires nested timers as the fake clock
// crosses them. What is measured — phases, verdict text, event order,
// probe/send counts — reads none of the wall clock, so fake time measures
// exactly what real time measured. settled()/settledWatch() advance the fake
// clock until the machine settles instead of polling real time; a machine
// that never settles still fails the test, exactly as before.
beforeEach(() => {
  vi.useFakeTimers();
});
afterEach(() => {
  vi.useRealTimers();
});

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
  for (let elapsed = 0; elapsed < ms; elapsed += 50) {
    await vi.advanceTimersByTimeAsync(50);
    const s = get();
    if (s !== null && (s.phase === 'done' || s.phase === 'failed' || s.phase === 'stopped')) return s;
  }
  const s = get();
  throw new Error(`cycle never settled: ${s === null ? 'no snapshot' : s.phase}`);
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
    // The first cycle issues on its own timer; advance past its interval,
    // then prove the refused second call contributed no second command.
    await vi.advanceTimersByTimeAsync(400);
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
    await vi.advanceTimersByTimeAsync(350);
    expect(ops.stop('bench')).toBe(true);
    const before = c.probes;
    await vi.advanceTimersByTimeAsync(700);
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
    await vi.advanceTimersByTimeAsync(150);
    // The cycle is blocked inside issue(); probe #1 (the pre-state) already ran.
    expect(probeCalls).toBe(1);
    expect(ops.stop('gate')).toBe(true);
    releaseIssue();
    await vi.advanceTimersByTimeAsync(500); // > two intervals: a resurrected cycle would probe again here
    expect(ops.snapshot('gate')?.phase).toBe('stopped');
    expect(probeCalls).toBe(1);
  });

  it('dispose() during an in-flight probe: no further probe and no re-armed timer', async () => {
    // dispose() clears the map and the timers, but a step already suspended on
    // this.probe(...) used to resume into the answered branch and re-arm - the
    // cycle kept probing invisibly, contradicting "dispose() clears every
    // pending timer". The post-await identity check must stop it.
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
    await vi.advanceTimersByTimeAsync(400);
    expect(probeCalls).toBe(2); // sitting inside the second probe when disposed
    const spy = vi.spyOn(globalThis, 'setTimeout');
    ops.dispose();
    releaseSecondProbe(true);
    // Advance past several intervals on the fake clock: if anything under test
    // re-armed a timer here, it fires inside this advance and the probe count
    // below catches it.
    await vi.advanceTimersByTimeAsync(800);
    expect(probeCalls).toBe(2); // nothing probed after dispose
    const reArmed = spy.mock.calls.filter(
      (call) => typeof call[1] === 'number' && (call[1] as number) <= 300,
    ).length;
    expect(reArmed).toBe(0); // no short-interval timer was armed post-dispose
    spy.mockRestore();
  });
});


// The guard these tests pin is the one that was missing: wol_wake used to answer
// only "socket send succeeded", so an operator with no status to read coped by
// firing more packets and polling by hand. A watch now owns the observation, and a
// second wake for a MAC that is already being watched sends nothing at all.

function makeWatch(opts: { probe: (n: number) => boolean; sendOk?: boolean }) {
  const c = { sends: 0, probes: 0 };
  const results = (): WakeResult[] => [
    {
      sent: opts.sendOk !== false,
      target: MAC,
      broadcast: '192.0.2.255',
      port: 9,
      ...(opts.sendOk === false ? { detail: 'EPERM' } : {}),
    },
  ];
  const w = new WakeWatch({
    send: async () => {
      c.sends += 1;
      return results();
    },
    probe: async () => {
      c.probes += 1;
      return opts.probe(c.probes);
    },
  });
  return { w, c };
}

async function settledWatch(w: WakeWatch, ms = 5000) {
  for (let elapsed = 0; elapsed < ms; elapsed += 50) {
    await vi.advanceTimersByTimeAsync(50);
    const s = w.snapshot(MAC);
    if (s !== null && s.status !== 'watching') return s;
  }
  const s = w.snapshot(MAC);
  throw new Error(`watch never settled: ${s === null ? 'no snapshot' : s.status}`);
}

describe('WakeWatch', () => {
  it('sends exactly one round and then observes', async () => {
    const { w, c } = makeWatch({ probe: () => false });
    const r = await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(r.duplicate).toBe(false);
    expect(c.sends).toBe(1);
    expect(r.snapshot.status).toBe('watching');
    expect(r.snapshot.sentTargets).toBe(1);
    w.dispose();
  });

  it('refuses to send a second packet while a watch is running', async () => {
    const { w, c } = makeWatch({ probe: () => false });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    const again = await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(again.duplicate).toBe(true);
    expect(c.sends).toBe(1);
    expect(again.snapshot.status).toBe('watching');
    w.dispose();
  });

  it('reports awake with the time to first reply, and stops probing after it', async () => {
    const { w, c } = makeWatch({ probe: (n) => n >= 3 });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 2000 });
    const s = await settledWatch(w);
    expect(s.status).toBe('awake');
    expect(s.awakeAfterMs).not.toBeNull();
    expect(s.probes).toBe(3);
    const atAwake = c.probes;
    await vi.advanceTimersByTimeAsync(700);
    expect(c.probes).toBe(atAwake);
    expect(wakeWatchText(s)).toMatch(/AWAKE/);
    expect(wakeWatchText(s)).not.toMatch(/NOT OBSERVED/);
  });

  it('times out without ever claiming the packet failed to arrive', async () => {
    const { w, c } = makeWatch({ probe: () => false });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    const s = await settledWatch(w);
    expect(s.status).toBe('timeout');
    expect(c.probes).toBeGreaterThanOrEqual(2);
    const text = wakeWatchText(s);
    expect(text).toMatch(/NOT OBSERVED/);
    expect(text).toMatch(/target\(s\) transmitted/);
    expect(text).toMatch(/consistent/);
    expect(text).not.toMatch(/wake failed|did not arrive/i);
  });

  it('does not observe anything when nothing was transmitted', async () => {
    const { w, c } = makeWatch({ probe: () => false, sendOk: false });
    const r = await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(r.snapshot.status).toBe('stopped');
    const before = c.probes;
    await vi.advanceTimersByTimeAsync(700);
    expect(c.probes).toBe(before);
    expect(wakeWatchText(r.snapshot)).toMatch(/STOPPED/);
  });

  it('accepts any MAC spelling and keys them identically', async () => {
    const { w, c } = makeWatch({ probe: () => false });
    await w.start({ mac: 'aa:bb:cc:dd:ee:ff', address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    const again = await w.start({ mac: 'AA-BB-CC-DD-EE-FF', address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(again.duplicate).toBe(true);
    expect(c.sends).toBe(1);
    expect(w.snapshot('aabbccddeeff')?.status).toBe('watching');
    w.dispose();
  });

  it('rejects a malformed MAC before sending', async () => {
    const { w, c } = makeWatch({ probe: () => false });
    await expect(w.start({ mac: 'zz-zz', address: ADDR })).rejects.toMatchObject({ code: 'BAD_ARGS' });
    expect(c.sends).toBe(0);
  });

  it('dispose clears every pending probe', async () => {
    const { w, c } = makeWatch({ probe: () => false });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 3000 });
    w.dispose();
    const before = c.probes;
    await vi.advanceTimersByTimeAsync(700);
    expect(c.probes).toBe(before);
  });

  it('refuses a watch beyond the cap without leaving a zombie entry behind', async () => {
    // The cap refusal used to leave the rejected state in the map (drop() clears
    // the timer and flips the status but does not delete), so power_status listed
    // a watch that never sent anything and a later start() for the same MAC saw
    // a stale non-watching record. The refusal must remove what it refused.
    const { w } = makeWatch({ probe: () => false });
    for (let i = 0; i < 32; i++) {
      const mac = `AA-BB-CC-DD-EE-${String(i).padStart(2, '0')}`;
      await w.start({ mac, address: ADDR, intervalMs: 250, timeoutMs: 60000 });
    }
    expect(w.list()).toHaveLength(32);
    await expect(w.start({ mac: 'AA-BB-CC-DD-EE-F0', address: ADDR, intervalMs: 250, timeoutMs: 60000 })).rejects.toMatchObject({
      code: 'BAD_ARGS',
    });
    // Exactly the 32 running watches remain; the refused MAC has no record at
    // all, so power_status does not list a phantom and a retry starts clean.
    expect(w.list()).toHaveLength(32);
    expect(w.snapshot('AA-BB-CC-DD-EE-F0')).toBeNull();
    w.dispose();
  });
});


// The bug these pin: ping silence was reported as "likely powered off ... this is
// the case WoL is for", turning an inference into an instruction. Measured
// 2026-12-10: a box with 1,006,330 s of uptime answered no ping, no SSH and no
// RDP while running, with a wedged shutdown state machine — a magic packet had
// nothing to act on. Silence must be reported as silence.
describe('unreachableSshNote', () => {
  it('does not assert the box is powered off, and does not steer the operator to WoL', () => {
    const s = unreachableSshNote();
    expect(s).not.toMatch(/likely powered off/i);
    expect(s).not.toMatch(/case WoL is for/i);
  });

  it('states that ping silence does not measure power state', () => {
    expect(unreachableSshNote()).toMatch(/silence does not measure power state/i);
  });
});

const sent = (broadcast: string): WakeResult => ({ sent: true, target: MAC, broadcast, port: 9 });

describe('wolSummary', () => {
  it('labels the outcome a socket send, denying both delivery and wake evidence', () => {
    const s = wolSummary(MAC, [sent('192.0.2.255')]);
    expect(s).toMatch(/not evidence the frame reached/i);
    expect(s).toMatch(/not evidence of a wake/i);
    expect(s).toContain('1/1');
    expect(s).toContain('192.0.2.255=transmitted');
  });

  it('never reads as a completed wake when every target transmitted', () => {
    const s = wolSummary(MAC, [sent('192.0.2.255'), sent('198.51.100.255'), sent('255.255.255.255')]);
    expect(s).toMatch(/3\/3/);
    expect(s).not.toMatch(/\bwoken\b|wake success|the machine woke/i);
  });

  it('carries the failure detail for a target that did not transmit', () => {
    const s = wolSummary(MAC, [
      sent('192.0.2.255'),
      { sent: false, target: MAC, broadcast: '198.51.100.255', port: 9, detail: 'EPERM' },
    ]);
    expect(s).toContain('1/2');
    expect(s).toContain('198.51.100.255=FAILED (EPERM)');
  });

  it('reports the port it sent to', () => {
    expect(wolSummary(MAC, [{ sent: true, target: MAC, broadcast: '192.0.2.255', port: 7 }])).toContain('port 7');
  });
});

// ===========================================================================
// Shape-lock for the LAN power tools — C4 consolidation.
//
// History of this file (same protocol as test/net-probe-shape.test.ts):
//   * PRE-MERGE it pinned the old surface (host_reboot / host_shutdown side
//     by side, sharing the power shape) and passed 3/3 on the old registry -
//     baseline-green before anything changed.
//   * It was then rewritten to this merged host_power contract and run ONCE
//     against the old registry to prove it fails there (fail-before).
//   * POST-MERGE it must pass on the new registry (pass-after), including the
//     registered-name assertions proving host_reboot / host_shutdown are
//     genuinely gone - no aliases, no shims.
//   * Both tools were then merged again into one `power` action tool
//     (shutdown/reboot fire-and-forget + cycle tracked; lead ruling: uniform
//     confirm:"yes" with an action-specific hint, timeoutMs per-member). This
//     describe now locks THAT contract; the per-action detail (duplicate
//     refusal, mac-ignored early return, production caution, phantom-cycle
//     regression) lives in test/power-tools-characterization.test.ts, which
//     was written fail-before against the pre-merge registry (16 green pins
//     + 1 red regression) and retargeted green after the merge.
//
// The success path (the actual reboot/shutdown commands) is pinned by the
// PowerOps suites; this file locks the TOOL surface: names, schemas, and the
// refusal gates.
// ===========================================================================

type Tool = { description: string; inputSchema: Record<string, any>; cb: (args: any) => Promise<any> };

describe('power tool surface (merged power)', () => {
  let tools: Map<string, Tool>;
  let dir: string;
  let prevHosts: string | undefined;

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-power-shape-'));
    prevHosts = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    tools = new Map();
    const fakeServer = {
      registerTool: (name: string, meta: any, cb: any) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema, cb });
      },
    };
    const unreachable = (() => {
      throw new Error('no ssh transport in the shape test');
    }) as unknown as SshTransport;
    registerTools(fakeServer as unknown as McpServer, null, unreachable);
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
    if (prevHosts === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHosts;
  });

  it('registers power and NOT the pre-merge names (no aliases, no shims)', () => {
    expect(tools.has('power')).toBe(true);
    expect(tools.has('wol_wake')).toBe(false);
    expect(tools.has('power_status')).toBe(false);
    expect(tools.has('power_cycle')).toBe(false);
    expect(tools.has('host_power')).toBe(false);
    expect(tools.has('host_reboot')).toBe(false);
    expect(tools.has('host_shutdown')).toBe(false);
    const desc = tools.get('power')!.description;
    expect(desc).toContain('reboot');
    expect(desc).toContain('shutdown');
    expect(desc).toContain('cycle');
  });

  it('pins the merged schema: action union with per-member fields', () => {
    // zod v4 unwrap: the registered schema is a ZodEffects (superRefine) around
    // z.object({ description?, args }); each union member is a ZodObject.
    const unwrap = (s: any): Record<string, any> =>
      typeof s?.safeParse === 'function' ? s._zod?.def?.shape : s;
    const shape = unwrap(tools.get('power')!.inputSchema);
    // registerActionTool shape: { description?, args: discriminatedUnion }.
    expect(Object.keys(shape).sort()).toEqual(['args', 'description']);
    const args = shape.args as any;
    const options = (args.options ?? args._zod?.def?.options) as any[];
    expect(options.length).toBe(4);
    const find = (action: string) => {
      const opt = options.find((o) => {
        try {
          unwrap(o).action.parse(action);
          return true;
        } catch {
          return false;
        }
      });
      if (!opt) throw new Error(`no member registered for action '${action}'`);
      return unwrap(opt) as Record<string, any>;
    };
    // Fire-and-forget member: the old host_power shape over verbatim.
    const untracked = find('reboot');
    expect(Object.keys(untracked).sort()).toEqual(['action', 'confirm', 'host', 'timeoutMs']);
    expect(untracked.action.parse('reboot')).toBe('reboot');
    expect(untracked.action.parse('shutdown')).toBe('shutdown');
    expect(() => untracked.action.parse(undefined)).toThrow();
    expect(() => untracked.action.parse('restart')).toThrow();
    expect(untracked.confirm.parse(undefined)).toBeUndefined();
    expect(untracked.confirm.parse('yes')).toBe('yes');
    expect(() => untracked.confirm.parse('no')).toThrow();
    expect(untracked.timeoutMs.parse(undefined)).toBe(15000);
    // Tracked member: the old power_cycle shape, minus timeoutMs (ruling:
    // timeoutMs stays per-member; the cycle keeps its internal 30000).
    const cycle = find('cycle');
    expect(() => cycle.action.parse('reboot')).toThrow();
    expect('timeoutMs' in cycle).toBe(false);
    // Unit-1 fold: the wake and status members joined the same union.
    expect(Object.keys(find('wake')).sort()).toEqual(['action', 'address', 'broadcast', 'mac', 'observeMs', 'port', 'probeIntervalMs']);
    expect(Object.keys(find('status')).sort()).toEqual(['action', 'id']);
  });

  it('refuses without confirm:"yes", naming the action, with an action-specific hint', async () => {
    for (const action of ['reboot', 'shutdown', 'cycle']) {
      const res = await tools.get('power')!.cb({ args: { action } });
      expect(res.isError).toBe(true);
      expect(res.structuredContent.code).toBe('BAD_ARGS');
      expect(res.structuredContent.message).toContain(action);
      expect(res.structuredContent.hint).toContain('confirm:"yes"');
    }
  });
});
