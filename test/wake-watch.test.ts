import { describe, it, expect } from 'vitest';
import { WakeWatch, wakeWatchText } from '../src/transports/wakewatch.js';
import type { WakeResult } from '../src/transports/netprobe.js';

// The guard these tests pin is the one that was missing: wol_wake used to answer
// only "socket send succeeded", so an operator with no status to read coped by
// firing more packets and polling by hand. A watch now owns the observation, and a
// second wake for a MAC that is already being watched sends nothing at all.
const MAC = 'AA-BB-CC-DD-EE-FF';
const ADDR = '192.0.2.11';
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function make(opts: { probe: (n: number) => boolean; sendOk?: boolean }) {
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

async function settled(w: WakeWatch, ms = 5000) {
  const started = Date.now();
  for (;;) {
    const s = w.snapshot(MAC);
    if (s !== null && s.status !== 'watching') return s;
    if (Date.now() - started > ms) throw new Error(`watch never settled: ${s === null ? 'no snapshot' : s.status}`);
    await sleep(40);
  }
}

describe('WakeWatch', () => {
  it('sends exactly one round and then observes', async () => {
    const { w, c } = make({ probe: () => false });
    const r = await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(r.duplicate).toBe(false);
    expect(c.sends).toBe(1);
    expect(r.snapshot.status).toBe('watching');
    expect(r.snapshot.sentTargets).toBe(1);
    w.dispose();
  });

  it('refuses to send a second packet while a watch is running', async () => {
    const { w, c } = make({ probe: () => false });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    const again = await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(again.duplicate).toBe(true);
    expect(c.sends).toBe(1);
    expect(again.snapshot.status).toBe('watching');
    w.dispose();
  });

  it('reports awake with the time to first reply, and stops probing after it', async () => {
    const { w, c } = make({ probe: (n) => n >= 3 });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 2000 });
    const s = await settled(w);
    expect(s.status).toBe('awake');
    expect(s.awakeAfterMs).not.toBeNull();
    expect(s.probes).toBe(3);
    const atAwake = c.probes;
    await sleep(700);
    expect(c.probes).toBe(atAwake);
    expect(wakeWatchText(s)).toMatch(/AWAKE/);
    expect(wakeWatchText(s)).not.toMatch(/NOT OBSERVED/);
  });

  it('times out without ever claiming the packet failed to arrive', async () => {
    const { w, c } = make({ probe: () => false });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    const s = await settled(w);
    expect(s.status).toBe('timeout');
    expect(c.probes).toBeGreaterThanOrEqual(2);
    const text = wakeWatchText(s);
    expect(text).toMatch(/NOT OBSERVED/);
    expect(text).toMatch(/target\(s\) transmitted/);
    expect(text).toMatch(/consistent/);
    expect(text).not.toMatch(/wake failed|did not arrive/i);
  });

  it('does not observe anything when nothing was transmitted', async () => {
    const { w, c } = make({ probe: () => false, sendOk: false });
    const r = await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(r.snapshot.status).toBe('stopped');
    const before = c.probes;
    await sleep(700);
    expect(c.probes).toBe(before);
    expect(wakeWatchText(r.snapshot)).toMatch(/STOPPED/);
  });

  it('accepts any MAC spelling and keys them identically', async () => {
    const { w, c } = make({ probe: () => false });
    await w.start({ mac: 'aa:bb:cc:dd:ee:ff', address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    const again = await w.start({ mac: 'AA-BB-CC-DD-EE-FF', address: ADDR, intervalMs: 250, timeoutMs: 1000 });
    expect(again.duplicate).toBe(true);
    expect(c.sends).toBe(1);
    expect(w.snapshot('aabbccddeeff')?.status).toBe('watching');
    w.dispose();
  });

  it('rejects a malformed MAC before sending', async () => {
    const { w, c } = make({ probe: () => false });
    await expect(w.start({ mac: 'zz-zz', address: ADDR })).rejects.toMatchObject({ code: 'BAD_ARGS' });
    expect(c.sends).toBe(0);
  });

  it('dispose clears every pending probe', async () => {
    const { w, c } = make({ probe: () => false });
    await w.start({ mac: MAC, address: ADDR, intervalMs: 250, timeoutMs: 3000 });
    w.dispose();
    const before = c.probes;
    await sleep(700);
    expect(c.probes).toBe(before);
  });

  it('refuses a watch beyond the cap without leaving a zombie entry behind', async () => {
    // The cap refusal used to leave the rejected state in the map (drop() clears
    // the timer and flips the status but does not delete), so power_status listed
    // a watch that never sent anything and a later start() for the same MAC saw
    // a stale non-watching record. The refusal must remove what it refused.
    const { w } = make({ probe: () => false });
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
