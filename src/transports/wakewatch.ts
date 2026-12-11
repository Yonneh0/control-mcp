import { ControlError } from '../errors.js';
import { normalizeMac, ping, sendWake, type WakeResult } from './netprobe.js';

/**
 * A wake-watch: send one magic packet, then observe the address the machine is
 * expected to answer on, and turn "I sent a UDP datagram" into a measured verdict.
 *
 * Why this exists: the wake action (power, action "wake") could previously only report socket-send success, so
 * an operator (or an agent) had no status to read and coped by re-sending packets
 * and polling by hand - which reads as a spamming tool and proves nothing. The
 * watch is owned by the server, survives the call that started it, and refuses a
 * second packet while one is already in flight.
 */
export type WakeWatchStatus = 'watching' | 'awake' | 'timeout' | 'stopped';

export interface WakeWatchSnapshot {
  mac: string;
  address: string;
  port: number;
  status: WakeWatchStatus;
  startedAt: string;
  elapsedMs: number;
  /** Ms left before the watch gives up; 0 once it is finished. */
  remainingMs: number;
  /** Magic-packet rounds transmitted by this watch (0 or 1 by design). */
  sends: number;
  sentTargets: number;
  probes: number;
  lastProbeAt: string | null;
  awakeAt: string | null;
  awakeAfterMs: number | null;
  intervalMs: number;
  timeoutMs: number;
  sendResults: WakeResult[];
}

export interface WakeWatchDeps {
  send?: (mac: string, opts: { broadcast?: string; port?: number }) => Promise<WakeResult[]>;
  probe?: (address: string, timeoutMs: number) => Promise<boolean>;
  now?: () => number;
}

interface WatchState {
  mac: string;
  address: string;
  port: number;
  status: WakeWatchStatus;
  startedAtMs: number;
  sends: number;
  sentTargets: number;
  probes: number;
  lastProbeAtMs: number | null;
  awakeAtMs: number | null;
  intervalMs: number;
  timeoutMs: number;
  sendResults: WakeResult[];
  timer: NodeJS.Timeout | null;
}

const DEFAULT_TIMEOUT_MS = 180000;
const MIN_TIMEOUT_MS = 1000;
const MAX_TIMEOUT_MS = 900000;
const DEFAULT_INTERVAL_MS = 5000;
const MIN_INTERVAL_MS = 250;
const MAX_INTERVAL_MS = 60000;
const PROBE_TIMEOUT_MS = 1200;
const MAX_WATCHES = 32;

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, Math.floor(value)));
}

function fmtMs(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`;
}

export function describeWakeWatchPolicy(): string {
  return (
    'A wake-watch is one magic packet plus timed probes of one address, poll-based and never push: it pings ' +
    'the address every intervalMs (5000 ms default, 250 ms floor) until the first reply or until timeoutMs ' +
    'elapses (180000 ms default, 15 min ceiling). Verdicts are measured, never inferred: awake means the ' +
    'address actually answered a probe and reports the elapsed time to the first reply; timeout means no ' +
    'probe was answered within the window and is NOT a claim that the packet was undelivered (a powered-off ' +
    'NIC in G3, an unarmed device, or a switch that drops directed broadcast are all consistent with it); ' +
    'stopped means nothing was transmitted, so nothing is being observed. While a watch for a MAC is ' +
    'watching, power (action "wake") will not send another packet for that MAC - re-sending does not boot a machine ' +
    'faster - and returns the running snapshot instead. Watches live in this process only: they are lost on ' +
    'a server restart, and dispose() clears every pending timer.'
  );
}

export class WakeWatch {
  private readonly send: (mac: string, opts: { broadcast?: string; port?: number }) => Promise<WakeResult[]>;
  private readonly probe: (address: string, timeoutMs: number) => Promise<boolean>;
  private readonly now: () => number;
  private readonly watches = new Map<string, WatchState>();

  constructor(deps: WakeWatchDeps = {}) {
    this.send = deps.send ?? sendWake;
    this.probe = deps.probe ?? ping;
    this.now = deps.now ?? Date.now;
  }

  /**
   * Start observing a wake. Sends exactly one round of magic packets, unless a
   * watch for this MAC is already running - in which case nothing is sent and the
   * live snapshot comes back with duplicate: true.
   */
  async start(opts: {
    mac: string;
    address: string;
    port?: number;
    broadcast?: string;
    timeoutMs?: number;
    intervalMs?: number;
  }): Promise<{ snapshot: WakeWatchSnapshot; duplicate: boolean }> {
    const hex = normalizeMac(opts.mac);
    if (hex === null) throw new ControlError('BAD_ARGS', `Invalid MAC address: ${opts.mac}`, { mac: opts.mac });

    const existing = this.watches.get(hex);
    if (existing !== undefined && existing.status === 'watching') {
      return { snapshot: this.snapshotOf(existing), duplicate: true };
    }

    const state: WatchState = {
      mac: hex,
      address: opts.address,
      port: opts.port ?? 9,
      status: 'watching',
      startedAtMs: this.now(),
      sends: 0,
      sentTargets: 0,
      probes: 0,
      lastProbeAtMs: null,
      awakeAtMs: null,
      intervalMs: clamp(opts.intervalMs ?? DEFAULT_INTERVAL_MS, MIN_INTERVAL_MS, MAX_INTERVAL_MS),
      timeoutMs: clamp(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS, MIN_TIMEOUT_MS, MAX_TIMEOUT_MS),
      sendResults: [],
      timer: null,
    };
    // Register before the send is awaited so a duplicate call racing this one sees
    // the watch and holds its packet instead of firing a second.
    this.watches.set(hex, state);
    if (this.watches.size > MAX_WATCHES) {
      this.pruneFinished();
      if (this.watches.size > MAX_WATCHES) {
        // Remove the rejected watch entirely: drop() only clears its timer and
        // flips the status, so leaving it in the map would list a phantom
        // "stopped" watch that never sent anything, and a retry for this MAC
        // would start from a stale record.
        this.watches.delete(hex);
        this.drop(state);
        throw new ControlError(
          'BAD_ARGS',
          `too many wake-watches (${MAX_WATCHES}) and none has finished; read power (action "status") and wait for one to settle`,
          { mac: hex, watches: this.list().length },
          'power (action "status") lists every watch with its status; finished ones free a slot immediately',
        );
      }
    }

    let results: WakeResult[];
    try {
      results = await this.send(opts.mac, { broadcast: opts.broadcast, port: opts.port });
    } catch (err: unknown) {
      this.drop(state);
      throw err;
    }
    // Cancelled while the packet was in flight (dispose()): do not resurrect it.
    if (this.watches.get(hex) !== state) return { snapshot: this.snapshotOf(state), duplicate: false };

    state.sendResults = results;
    state.sends = 1;
    state.sentTargets = results.filter((r) => r.sent).length;
    if (state.sentTargets === 0) {
      // Nothing left this machine, so there is nothing to attribute a reply to.
      state.status = 'stopped';
      return { snapshot: this.snapshotOf(state), duplicate: false };
    }
    this.arm(state);
    return { snapshot: this.snapshotOf(state), duplicate: false };
  }

  private arm(state: WatchState): void {
    if (state.status !== 'watching' || state.timer !== null) return;
    state.timer = setTimeout(() => {
      state.timer = null;
      this.tick(state);
    }, state.intervalMs);
    // A pending watch must never be the reason the server cannot exit.
    if (typeof state.timer.unref === 'function') state.timer.unref();
  }

  private tick(state: WatchState): void {
    if (state.status !== 'watching') return;
    if (this.now() - state.startedAtMs >= state.timeoutMs) {
      state.status = 'timeout';
      return;
    }
    state.probes += 1;
    state.lastProbeAtMs = this.now();
    let p: Promise<boolean>;
    try {
      p = this.probe(state.address, PROBE_TIMEOUT_MS);
    } catch {
      state.status = 'timeout';
      return;
    }
    p.then((ok) => {
      if (state.status !== 'watching') return;
      if (ok) {
        state.awakeAtMs = this.now();
        state.status = 'awake';
        return;
      }
      this.arm(state);
    }).catch(() => {
      // A probe that throws is a probe that was not answered: keep watching until
      // the deadline rather than ending the watch on a local error.
      if (state.status === 'watching') this.arm(state);
    });
  }

  snapshot(mac: string): WakeWatchSnapshot | null {
    const hex = normalizeMac(mac);
    if (hex === null) return null;
    const state = this.watches.get(hex);
    return state === undefined ? null : this.snapshotOf(state);
  }

  list(): WakeWatchSnapshot[] {
    const out: WakeWatchSnapshot[] = [];
    for (const state of this.watches.values()) out.push(this.snapshotOf(state));
    return out;
  }

  stop(mac: string): boolean {
    const hex = normalizeMac(mac);
    if (hex === null) return false;
    const state = this.watches.get(hex);
    if (state === undefined) return false;
    this.drop(state);
    this.watches.delete(hex);
    return true;
  }

  dispose(): void {
    for (const state of this.watches.values()) this.drop(state);
    this.watches.clear();
  }

  private drop(state: WatchState): void {
    if (state.timer !== null) {
      clearTimeout(state.timer);
      state.timer = null;
    }
    if (state.status === 'watching') state.status = 'stopped';
  }

  private pruneFinished(): void {
    for (const [key, state] of this.watches) {
      if (state.status !== 'watching') {
        this.drop(state);
        this.watches.delete(key);
      }
    }
  }

  private snapshotOf(state: WatchState): WakeWatchSnapshot {
    const at = this.now();
    const elapsed = at - state.startedAtMs;
    const done = state.status !== 'watching';
    return {
      mac: state.mac,
      address: state.address,
      port: state.port,
      status: state.status,
      startedAt: new Date(state.startedAtMs).toISOString(),
      elapsedMs: elapsed,
      remainingMs: done ? 0 : Math.max(0, state.timeoutMs - elapsed),
      sends: state.sends,
      sentTargets: state.sentTargets,
      probes: state.probes,
      lastProbeAt: state.lastProbeAtMs === null ? null : new Date(state.lastProbeAtMs).toISOString(),
      awakeAt: state.awakeAtMs === null ? null : new Date(state.awakeAtMs).toISOString(),
      awakeAfterMs: state.awakeAtMs === null ? null : state.awakeAtMs - state.startedAtMs,
      intervalMs: state.intervalMs,
      timeoutMs: state.timeoutMs,
      sendResults: state.sendResults,
    };
  }
}

/** One honest line per watch. Status words are measured, never inferred. */
export function wakeWatchText(s: WakeWatchSnapshot): string {
  const head = `wake-watch ${s.mac} → ${s.address}`;
  if (s.status === 'awake') {
    return `${head}: AWAKE — answered after ${fmtMs(s.awakeAfterMs ?? 0)} (${s.probes} probes, ${s.sentTargets}/${s.sendResults.length} target(s) transmitted)`;
  }
  if (s.status === 'timeout') {
    return (
      `${head}: NOT OBSERVED — no probe answered within ${fmtMs(s.timeoutMs)} (${s.probes} probes). ` +
      `${s.sentTargets}/${s.sendResults.length} target(s) transmitted, so the packet left this machine; ` +
      `an unpowered NIC (G3), a device not armed for wake, or a switch that drops broadcast are all consistent with this`
    );
  }
  if (s.status === 'stopped') {
    return `${head}: STOPPED — 0/${s.sendResults.length} target(s) transmitted, so nothing is being observed`;
  }
  return `${head}: watching every ${fmtMs(s.intervalMs)}, ${fmtMs(s.remainingMs)} left (${s.probes} probes so far, ${s.sentTargets}/${s.sendResults.length} target(s) transmitted); no reply yet`;
}
