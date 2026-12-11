import { ControlError } from '../errors.js';
import { normalizeMac, ping, sendWake, type WakeResult } from './netprobe.js';

/**
 * Tracked power cycles: shutdown → confirm silence → magic packet → confirm reply,
 * run by the server and read back with a timeline, instead of an operator firing a
 * shutdown and then guessing whether it took.
 *
 * The invariant this module exists to protect: **remotely observable silence is not
 * power state.** Every field and every sentence here says "silent" or "answered",
 * never "off" or "on", because ping silence is equally consistent with powered off,
 * asleep, wedged mid-shutdown, or off-network. That distinction is the whole reason
 * a real machine was probed repeatedly for an hour before it turned out to have
 * 1,006,330 s of uptime behind a hung shutdown.
 */
export type PowerPhase =
  | 'issuing'
  | 'waiting_down'
  | 'waking'
  | 'waiting_up'
  | 'done'
  | 'failed'
  | 'stopped';

export type PowerMode = 'shutdown' | 'reboot';

export interface PowerCycleEvent {
  at: string;
  atMs: number;
  phase: PowerPhase;
  note: string;
}

export interface PowerCycleSnapshot {
  id: string;
  host?: string;
  address: string;
  mac: string | null;
  mode: PowerMode;
  wake: boolean;
  force: boolean;
  phase: PowerPhase;
  verdict: string;
  startedAt: string;
  startedAtMs: number;
  elapsedMs: number;
  probes: number;
  /** First instant the address answered N consecutive silent probes (never "off"). */
  silentAtMs: number | null;
  /** First instant the address answered again (never "on"). */
  answeredAtMs: number | null;
  wakeSentAtMs: number | null;
  sendResults: WakeResult[];
  silentStreak: number;
  neededSilence: number;
  offWindowMs: number;
  onWindowMs: number;
  intervalMs: number;
  error: string | null;
  events: PowerCycleEvent[];
}

export interface PowerOpsDeps {
  send?: (mac: string, opts: { broadcast?: string; port?: number }) => Promise<WakeResult[]>;
  probe?: (address: string, timeoutMs: number) => Promise<boolean>;
  now?: () => number;
}

export interface PowerCycleRequest {
  id: string;
  host?: string;
  address: string;
  mac?: string;
  mode: PowerMode;
  wake: boolean;
  force: boolean;
  /**
   * Carried per cycle rather than per server: the command belongs to one resolved
   * host, and one PowerOps instance tracks cycles for many hosts.
   */
  issue: (kind: PowerMode, force: boolean) => Promise<void>;
  offWindowMs?: number;
  onWindowMs?: number;
  intervalMs?: number;
  silentStreakNeeded?: number;
  broadcast?: string;
  port?: number;
}

const DEFAULT_OFF_WINDOW_MS = 120000;
const DEFAULT_ON_WINDOW_MS = 300000;
// The floor is a guard against a nonsense window, not a suggested value; the
// defaults above are what production calls get. A low floor keeps the timeout
// paths of this state machine testable at all.
const MIN_WINDOW_MS = 1000;
const MAX_WINDOW_MS = 3600000;
const DEFAULT_INTERVAL_MS = 5000;
const MIN_INTERVAL_MS = 250;
const MAX_INTERVAL_MS = 60000;
const PROBE_TIMEOUT_MS = 1200;
const MAX_CYCLES = 16;

function clamp(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, Math.floor(value)));
}

function fmtMs(ms: number): string {
  const s = Math.max(0, Math.round(ms / 1000));
  if (s < 60) return `${s}s`;
  return `${Math.floor(s / 60)}m${String(s % 60).padStart(2, '0')}s`;
}

export function describePowerCyclePolicy(): string {
  return (
    'A power cycle is a tracked sequence, run by the server and read back with power (action "status") — poll-based, ' +
    'never push: issue shutdown (or reboot), then probe the address every intervalMs (5000 ms default) until ' +
    'it has missed silentStreakNeeded probes in a row (2 by default, because one dropped ping is a dropped ' +
    'ping), then send one magic packet unless wake=false, no MAC is known, or the mode is reboot ' +
    '(a rebooting host is expected to answer on its own; no packet is sent for it), then probe until the address ' +
    'answers or the window closes. Verdicts are measured transitions only: this tool CANNOT observe power ' +
    'state, so it reports SILENCE (no answer for N consecutive probes) and ANSWERED, never "off" or "on" — ' +
    'silence is equally consistent with powered off, asleep, wedged mid-shutdown, or off-network, and those ' +
    'need a console or the event log to tell apart. Windows commands are issued forced by default ' +
    '(force=true closes apps that would otherwise hang the shutdown forever); set force=false to let apps ' +
    'refuse it, which can leave the transition pending indefinitely. A second cycle for the same id is ' +
    'refused while one is running instead of stacking another shutdown. Cycles live in this process only: ' +
    'a server restart loses them, and dispose() clears every pending timer.'
  );
}

interface CycleState {
  id: string;
  host?: string;
  address: string;
  mac: string | null;
  mode: PowerMode;
  wake: boolean;
  force: boolean;
  broadcast?: string;
  port?: number;
  phase: PowerPhase;
  verdict: string;
  startedAtMs: number;
  probes: number;
  silentAtMs: number | null;
  answeredAtMs: number | null;
  wakeSentAtMs: number | null;
  sendResults: WakeResult[];
  streak: number;
  /** Set once the address answers ANY probe inside an off-window. A fast reboot
   *  answers again before the silence streak fills, so this is what separates
   *  "still up the whole time" from "never observed" - see the off-window verdict. */
  answeredDuringWindow: boolean;
  neededSilence: number;
  offWindowMs: number;
  onWindowMs: number;
  intervalMs: number;
  error: string | null;
  events: PowerCycleEvent[];
  timer: NodeJS.Timeout | null;
  busy: boolean;
  issue: (kind: PowerMode, force: boolean) => Promise<void>;
  /** Elapsed ms at which the current waiting_ phase began its own deadline. */
  phaseStartedAtMs: number;
}

export class PowerOps {
  private readonly send: (mac: string, opts: { broadcast?: string; port?: number }) => Promise<WakeResult[]>;
  private readonly probe: (address: string, timeoutMs: number) => Promise<boolean>;
  private readonly now: () => number;
  private readonly cycles = new Map<string, CycleState>();

  constructor(deps: PowerOpsDeps = {}) {
    this.send = deps.send ?? sendWake;
    this.probe = deps.probe ?? ping;
    this.now = deps.now ?? Date.now;
  }

  /**
   * Start a cycle and return immediately with the first snapshot; every later
   * transition is read with snapshot()/list(). One cycle per id at a time.
   */
  async start(req: PowerCycleRequest): Promise<{ snapshot: PowerCycleSnapshot; duplicate: boolean }> {
    const existing = this.cycles.get(req.id);
    if (existing !== undefined && (existing.phase === 'waiting_down' || existing.phase === 'waiting_up' || existing.phase === 'issuing' || existing.phase === 'waking')) {
      return { snapshot: this.snapshotOf(existing), duplicate: true };
    }
    if (this.cycles.size >= MAX_CYCLES) {
      this.pruneFinished();
      if (this.cycles.size >= MAX_CYCLES) {
        throw new ControlError(
          'BAD_ARGS',
          `too many power cycles tracked (${MAX_CYCLES}) and none has finished`,
          { cycles: this.list().length },
          'power (action "status") lists every cycle with its phase; finished ones free a slot immediately',
        );
      }
    }
    let mac: string | null = null;
    if (req.mac !== undefined && req.mac !== '') {
      mac = normalizeMac(req.mac);
      if (mac === null) throw new ControlError('BAD_ARGS', `Invalid MAC address: ${req.mac}`, { mac: req.mac });
    }
    const state: CycleState = {
      id: req.id,
      host: req.host,
      address: req.address,
      mac,
      mode: req.mode,
      wake: req.wake,
      force: req.force,
      broadcast: req.broadcast,
      port: req.port,
      phase: 'issuing',
      verdict: 'starting',
      startedAtMs: this.now(),
      probes: 0,
      silentAtMs: null,
      answeredAtMs: null,
      wakeSentAtMs: null,
      sendResults: [],
      streak: 0,
      answeredDuringWindow: false,
      neededSilence: clamp(req.silentStreakNeeded ?? 2, 1, 10),
      offWindowMs: clamp(req.offWindowMs ?? DEFAULT_OFF_WINDOW_MS, MIN_WINDOW_MS, MAX_WINDOW_MS),
      onWindowMs: clamp(req.onWindowMs ?? DEFAULT_ON_WINDOW_MS, MIN_WINDOW_MS, MAX_WINDOW_MS),
      intervalMs: clamp(req.intervalMs ?? DEFAULT_INTERVAL_MS, MIN_INTERVAL_MS, MAX_INTERVAL_MS),
      error: null,
      events: [],
      timer: null,
      busy: false,
      issue: req.issue,
      phaseStartedAtMs: this.now(),
    };
    // A rebooted host is EXPECTED to answer on its own schedule. Sending a
    // magic packet and then crediting the reply to it would invent causality
    // the state machine cannot see (measured live: MSI rebooted by itself at
    // +27s while the tracker sent a packet at +32s and called the +43s answer
    // "evidence the wake worked"). Normalize once, disclose via the event,
    // and let the snapshot report the effective value.
    if (state.mode === 'reboot' && state.wake) {
      state.wake = false;
      this.event(state, 'wake suppressed for mode "reboot": a rebooting host is expected to answer on its own schedule; a packet sent now would be credited with a return it may not have caused');
    }
    this.cycles.set(req.id, state);
    this.event(state, 'Where this cycle started is not measured: the address may or may not have been answering before the command.');
    // Kick the machine off; every later step runs from arm()/tick().
    this.arm(state, 0);
    return { snapshot: this.snapshotOf(state), duplicate: false };
  }

  private event(state: CycleState, note: string): void {
    const at = this.now();
    state.events.push({ at: new Date(at).toISOString(), atMs: at - state.startedAtMs, phase: state.phase, note });
  }

  private arm(state: CycleState, delayMs: number): void {
    if (state.timer !== null) clearTimeout(state.timer);
    state.timer = setTimeout(() => {
      state.timer = null;
      void this.step(state);
    }, delayMs);
    if (typeof state.timer.unref === 'function') state.timer.unref();
  }

  /**
   * True while the cycle is still tracked AND its phase has not been changed
   * under us: stop() flips the phase to 'stopped' but keeps the entry, dispose()
   * removes the entry entirely. run() awaits between every phase transition, and
   * a stop()/dispose() landing on one of those awaits must not be overwritten by
   * the resuming step - same post-await re-check pattern as wakewatch.ts.
   */
  private stillActive(state: CycleState, phase: PowerPhase): boolean {
    return this.cycles.get(state.id) === state && state.phase === phase;
  }

  private async step(state: CycleState): Promise<void> {
    if (state.phase === 'done' || state.phase === 'failed' || state.phase === 'stopped' || state.busy) return;
    state.busy = true;
    try {
      await this.run(state);
    } catch (err: unknown) {
      state.phase = 'failed';
      state.error = err instanceof Error ? err.message : String(err);
      state.verdict = `FAILED at ${state.phase}: ${state.error}`;
      this.event(state, state.verdict);
      return;
    } finally {
      state.busy = false;
    }
  }

  private async run(state: CycleState): Promise<void> {
    const at = this.now();
    const elapsed = at - state.startedAtMs;

    if (state.phase === 'issuing') {
      // Already silent? Then a shutdown is pointless — go straight to the wake and
      // report that the pre-state was not measured.
      const alive = await this.probe(state.address, PROBE_TIMEOUT_MS);
      if (!this.stillActive(state, 'issuing')) return;
      if (!alive) {
        this.event(state, `address ${state.address} did not answer before any command; skipping the shutdown (pre-state not measured)`);
        state.phase = state.wake && state.mac !== null ? 'waking' : 'waiting_up';
        state.phaseStartedAtMs = this.now();
        if (state.phase === 'waiting_up') {
          this.event(state, state.mode === 'reboot'
            ? 'mode reboot: no wake packet will be sent; waiting for the address to answer again on its own'
            : 'no wake packet requested (wake=false or no MAC known); waiting for the address to answer again on its own');
        }
        this.arm(state, 0);
        return;
      }
      this.event(state, `address ${state.address} answered before the command`);
      await state.issue(state.mode, state.force);
      if (!this.stillActive(state, 'issuing')) return;
      this.event(state, state.mode === 'reboot'
        ? `reboot command accepted${state.force ? ' (forced)' : ''}`
        : `shutdown command accepted${state.force ? ' (forced: open apps were closed rather than allowed to hold the transition)' : ''}`);
      state.phase = 'waiting_down';
      state.phaseStartedAtMs = this.now();
      state.streak = 0;
      state.answeredDuringWindow = false;
      this.arm(state, state.intervalMs);
      return;
    }

    if (state.phase === 'waiting_down') {
      if (at - state.phaseStartedAtMs >= state.offWindowMs) {
        state.phase = 'failed';
        if (state.answeredDuringWindow) {
          // The address answered at least once inside the window. For a reboot
          // that is consistent with a fast reboot answering again before the
          // streak fills - but polling cannot tell that apart from a command
          // that had no effect, so claim neither. The old text said "the
          // command did not take effect": an unmeasured causal claim,
          // forbidden by this module's measured-transolutions-only policy.
          state.verdict =
            state.mode === 'reboot'
              ? `NOT CONFIRMED: ${state.address} answered during the ${fmtMs(state.offWindowMs)} window after the reboot command — consistent with the reboot having completed (a fast reboot answers again before the silence streak fills), but polling cannot tell that apart from a command that had no effect; the down transition was NOT observed, so no claim is made either way.`
              : `FAILED: ${state.address} is STILL ANSWERING ${fmtMs(state.offWindowMs)} after the ${state.mode} command — the silence streak never filled within the window, so no down transition was observed: the command did not take effect; do not send a magic packet to a box that is still answering.`;
        } else {
          // No answer inside the window AND the streak never filled: the window
          // is shorter than the probe cadence needs. Nothing was observed either
          // way - do not claim the address was "still answering".
          state.verdict = `NOT CONFIRMED: ${state.address} never answered during the ${fmtMs(state.offWindowMs)} window and the silence streak (needed ${state.neededSilence}) did not fill within it — the down transition was NOT observed; the window may be shorter than the probe cadence needs.`;
        }
        this.event(state, state.verdict);
        return;
      }
      state.probes += 1;
      const answered = await this.probe(state.address, PROBE_TIMEOUT_MS);
      if (!this.stillActive(state, 'waiting_down')) return;
      if (answered) {
        state.streak = 0;
        state.answeredDuringWindow = true;
        this.arm(state, state.intervalMs);
        return;
      }
      state.streak += 1;
      if (state.streak < state.neededSilence) {
        this.arm(state, state.intervalMs);
        return;
      }
      state.silentAtMs = this.now();
      this.event(state, `silent: ${state.streak} consecutive probes unanswered at +${fmtMs(state.silentAtMs - state.startedAtMs)} (power state NOT measured)`);
      state.phase = state.wake && state.mac !== null ? 'waking' : 'waiting_up';
      state.phaseStartedAtMs = this.now();
      if (state.phase === 'waiting_up') {
        this.event(state, state.mode === 'reboot'
          ? 'mode reboot: no wake packet will be sent; waiting for the address to answer again on its own'
          : 'no wake packet requested (wake=false or no MAC known); waiting for the address to answer again on its own');
      }
      this.arm(state, state.intervalMs);
      return;
    }

    if (state.phase === 'waking') {
      const results = await this.send(state.mac as string, { broadcast: state.broadcast, port: state.port });
      // The packet went out or it did not: record that measured fact even if
      // tracking was stopped while the send was in flight. Only the phase
      // transition and the re-arm are conditional on still being tracked.
      state.sendResults = results;
      state.wakeSentAtMs = this.now();
      const ok = results.filter((r) => r.sent).length;
      this.event(state, `magic packet transmitted on ${ok}/${results.length} target(s) (a local socket send, not evidence of delivery)`);
      if (!this.stillActive(state, 'waking')) return;
      if (ok === 0) {
        state.phase = 'failed';
        state.verdict = `FAILED: no magic packet left this machine (0/${results.length} targets: ${results.map((r) => r.detail ?? '?').join(', ')}); nothing was observed afterwards.`;
        this.event(state, state.verdict);
        return;
      }
      state.phase = 'waiting_up';
      state.phaseStartedAtMs = this.now();
      this.arm(state, state.intervalMs);
      return;
    }

    if (state.phase === 'waiting_up') {
      const window = state.wakeSentAtMs === null ? state.onWindowMs : state.onWindowMs;
      if (at - state.phaseStartedAtMs >= window) {
        state.phase = 'failed';
        state.verdict = state.wakeSentAtMs === null
          ? `FAILED: ${state.address} did not answer within ${fmtMs(window)} of the ${state.mode} command — a stalled boot or a NIC that never came back.`
          : `FAILED: ${state.address} did not answer within ${fmtMs(window)} of the magic packet (silent since +${fmtMs((state.silentAtMs ?? 0) - state.startedAtMs)}). A NIC without standby power (G3), a device not armed for wake, or a switch that drops broadcast are all consistent — none of them measurable from here.`;
        this.event(state, state.verdict);
        return;
      }
      state.probes += 1;
      const answered = await this.probe(state.address, PROBE_TIMEOUT_MS);
      if (!this.stillActive(state, 'waiting_up')) return;
      if (!answered) {
        this.arm(state, state.intervalMs);
        return;
      }
      state.answeredAtMs = this.now();
      state.phase = 'done';
      const downLeg = state.silentAtMs === null ? null : state.silentAtMs - state.startedAtMs;
      const upLeg = state.answeredAtMs - state.startedAtMs;
      state.verdict =
        `DONE: ${state.mode} → silent${downLeg === null ? '' : ` at +${fmtMs(downLeg)}`}` +
        (state.wakeSentAtMs === null
          ? ` → answered again at +${fmtMs(upLeg)} (no wake packet involved).`
          : ` → magic packet at +${fmtMs(state.wakeSentAtMs - state.startedAtMs)} → answered at +${fmtMs(upLeg)} ` +
            `(temporal only: the packet precedes the answer, but a scheduled power-on or a manual press looks identical from polling; causality is not observable here).`);
      this.event(state, state.verdict);
      return;
    }
  }

  snapshot(id: string): PowerCycleSnapshot | null {
    const state = this.cycles.get(id);
    return state === undefined ? null : this.snapshotOf(state);
  }

  list(): PowerCycleSnapshot[] {
    const out: PowerCycleSnapshot[] = [];
    for (const state of this.cycles.values()) out.push(this.snapshotOf(state));
    return out;
  }

  stop(id: string): boolean {
    const state = this.cycles.get(id);
    if (state === undefined) return false;
    if (state.timer !== null) {
      clearTimeout(state.timer);
      state.timer = null;
    }
    if (state.phase !== 'done' && state.phase !== 'failed') {
      state.phase = 'stopped';
      state.verdict = `STOPPED at ${state.phase}: tracking ended; whatever the box was doing is no longer observed.`;
      this.event(state, state.verdict);
    }
    return true;
  }

  dispose(): void {
    for (const state of this.cycles.values()) {
      if (state.timer !== null) clearTimeout(state.timer);
      state.timer = null;
    }
    this.cycles.clear();
  }

  private pruneFinished(): void {
    for (const [key, state] of this.cycles) {
      if (state.phase === 'done' || state.phase === 'failed' || state.phase === 'stopped') this.cycles.delete(key);
    }
  }

  private snapshotOf(state: CycleState): PowerCycleSnapshot {
    const at = this.now();
    return {
      id: state.id,
      host: state.host,
      address: state.address,
      mac: state.mac,
      mode: state.mode,
      wake: state.wake,
      force: state.force,
      phase: state.phase,
      verdict: state.verdict,
      startedAt: new Date(state.startedAtMs).toISOString(),
      startedAtMs: state.startedAtMs,
      elapsedMs: at - state.startedAtMs,
      probes: state.probes,
      silentAtMs: state.silentAtMs,
      answeredAtMs: state.answeredAtMs,
      wakeSentAtMs: state.wakeSentAtMs,
      sendResults: state.sendResults,
      silentStreak: state.streak,
      neededSilence: state.neededSilence,
      offWindowMs: state.offWindowMs,
      onWindowMs: state.onWindowMs,
      intervalMs: state.intervalMs,
      error: state.error,
      events: state.events.slice(),
    };
  }
}
