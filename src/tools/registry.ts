import { z } from 'zod';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { CallToolResult } from '@modelcontextprotocol/sdk/types.js';
import { type AnySchema, type ShapeOutput, type ZodRawShapeCompat } from '@modelcontextprotocol/sdk/server/zod-compat.js';
import { ControlError, toolError, toolText } from '../errors.js';
import type { ControlConfig } from '../config/schema.js';
import {
  HostStore,
  HostResolveError,
  HOST_DESCRIPTION_MAX,
  HOST_USAGES,
  defaultHostsPath,
  hostClassification,
  hostUsageOf,
  sanitizeHostName,
  toResolvedHost,
  usageOfResolvedHost,
  type HostEntry,
  type ResolvedHost,
} from '../hosts/store.js';
import { checkCommand } from '../safety.js';
import { pickInterface } from '../capability.js';
import { SshTransport, type ExecResult } from '../transports/ssh.js';
import { localArpTable, localInfo, listenCdpWindows, ping, probeHost, probeTcp, sendWake, unreachableSshNote, wolSummary, type CdpNeighbor } from '../transports/netprobe.js';
import { CLSID_MsRdpClientNotSafeForScripting, DLL_PATH_DEFAULT, IID_IMsRdpExInstance, createInstanceViaFactory, failed, guidBuffer, hr, loadMsRdpEx, loadOle32, wrapCom, type ComObject } from '../transports/msrdpex.js';
import { findAllWindows, hotkey, keyPress, mouseClick, typeText, VK } from '../transports/wininput.js';
import { captureWindowPng } from '../transports/winsnapshot.js';
import { EventMonitor, describeEventSinkPolicy, type SystemEvent } from '../transports/monitor.js';
import { WakeWatch, describeWakeWatchPolicy, wakeWatchText } from '../transports/wakewatch.js';
import { PowerOps, describePowerCyclePolicy, type PowerMode } from '../transports/powerops.js';
import { adminRoot, adbAvailable, adbBinInfo, adbExec, currentApp, deviceState, dumpUi, findUiNodes, getSetting, inputKey, inputSwipe, inputTap, inputText, knownKeyNames, launchApp, listApps, listDevices, listDir, mediaControl, nowPlaying, openUrl, putSetting, pullFile, pushFile, recordScreen, resolveKeyCode, runUiPreset, screencapPng, setTextField, UI_PRESETS } from '../transports/adb.js';
import type { AppsScope, SettingsNs, UiNode, UiPreset, UiTarget } from '../transports/adb.js';
import { decodeWinEventJson, defenderRealtimeSetCommand, defenderSignatureUpdateCommand, defenderStatusCommand, eventQueryCommand, extractJson, firewallAddRuleCommand, firewallRemoveRuleCommand, firewallSetProfileCommand, firewallStatusCommand, isSelfSeverService, serviceChangeCommand, serviceStatusCommand, updateStatusCommand, updateTriggerCommand } from '../transports/windows.js';
import { DAY_MS, activeEntry, loadRegistry } from '../keys/state.js';
import { createSshAdapters, psSshdAuthKeysPath, rotateForce, type RotateOutcome } from '../keys/rotate.js';
import { purgeDue, type PurgeOutcome } from '../keys/purge.js';

// When a PowerShell command run over ssh fails, stderr can carry the echoed
// script, the CLIXML framing a redirected Write-Error produces, and the real
// error text all at once. Slicing the first 200 chars then shows framing/echo and
// buries the reason — e.g. the win tool's "nothing was changed" guard sentence.
// Prefer a line that names a known failure, else the last non-empty non-CLIXML
// line; fall back to a leading slice only when stderr is nothing but framing.
function psErrorReason(text: string, max = 240): string {
  const lines = text.split(/\r?\n/).map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith('#<Objs'));
  const preferred = lines.find((l) => /nothing was changed|did not resolve|read-back unverified|Cannot |not found|Access is denied|terminating|Exception/i.test(l));
  const reason = preferred ?? lines[lines.length - 1] ?? text.trim();
  return reason.length > max ? reason.slice(0, max) + '…' : reason;
}
import { applyPatch, buildGlobCommand, buildSearchCommand, looksBinary, parseFindOutput, parseGrepOutput, parseWinGlobOutput, parseWinSearchOutput, sliceLines, type PatchResult } from '../transports/fileops.js';
import { decodeUtf8Strict, detectLineEnding, detectLineEndingBytes, hasUtf8Bom, type LineEnding } from '../transports/utf8.js';
import { buildMetricsCommand, parseLinuxMetrics, parseWindowsMetrics } from '../transports/sysinfo.js';
import { join, win32 } from 'node:path';
import { homedir } from 'node:os';
import { existsSync, writeFileSync } from 'node:fs';

// Resolve the config location: an explicit CONTROL_MCP_CONFIG_PATH env var wins,
// otherwise the per-user %APPDATA%\control-mcp\config.toml default. The env
// override makes the server relocatable and testable without code changes.
export const CONTROL_MCP_CONFIG_PATH =
  process.env.CONTROL_MCP_CONFIG_PATH
  ?? join(process.env.APPDATA ?? join(homedir(), 'AppData', 'Roaming'), 'control-mcp', 'config.toml');

// The intent line carried by every action tool (lead ruling, tool consolidation):
// a short active-voice statement of what the call is doing, shown to the operator
// in the tool-call row. Never echoed into results; never treated as a measured
// fact. Required (schema-enforced) on state-changing actions.
const INTENT_DESCRIPTION =
  'Short active-voice statement of what this call is doing (5-10 words). Shown to the operator in the tool-call row; never treated as a measured fact.';

function requireAbsolute(value: string, argName: string): void {
  // win32 semantics: the server runs on Windows and a POSIX-looking path would
  // silently land on the current drive.
  if (!win32.isAbsolute(value)) throw new ControlError('BAD_ARGS', `${argName} must be an absolute local path`, { [argName]: value });
}

function exitLabel(res: ExecResult): string {
  // A lost connection mid-command is its own outcome: the remote process state
  // is UNKNOWN (it may still be running) — never a bare null exit code.
  if (res.connectionLost) return 'connection lost mid-command (outcome unknown; the remote process may still be running)';
  // A tool-call timeout is its own outcome: say so explicitly (with the "may
  // still be running" caveat) rather than as a bare null exit code.
  if (res.timedOut) return 'timed out (TERM requested; the remote process may still be running)';
  // ssh2 delivers signal=undefined (not null) on a normal close; only a real
  // server-confirmed signal is reported here.
  if (res.signal) return `killed by ${res.signal}`;
  return res.code === null ? 'exit code not reported' : `exit ${res.code}`;
}

// The self-target refusal, shared by power() and the power tool's boundary
// checks: a host that IS this machine (loopback forms, or any address the
// control machine answers on) must never be powered — the server and every
// transport die with it. It lives at module scope so the power tool can refuse
// at its boundary (before registering a tracked cycle) as well: before this
// hoist, a self-targeted tracked cycle registered synchronously and
// only failed inside power() asynchronously, leaving a phantom in the tracked
// list that the status action then reported as a running cycle.
function selfTargetRefusal(host: ResolvedHost): ControlError | null {
  const me = localInfo();
  const localAddrs = new Set<string>(me.addresses.map((a) => a.address.toLowerCase()));
  localAddrs.add(me.hostname.toLowerCase());
  // localhost/loopback resolve to this machine even when the config names them
  // differently, so refuse those forms before comparing addresses.
  const loopbackish = /^(localhost|loopback|\[?::1\]?|127(\.\d+){3})$/i;
  const candidates = [host.address, ...host.alternateAddresses];
  if (candidates.some((c) => loopbackish.test(c))) {
    return new ControlError(
      'TRANSPORT_SEVERED_RISK',
      `Refused: "${host.name}" targets localhost/loopback — the machine running control-mcp. This tool is for LAN boxes, not the control origin.`,
      { host: host.name, localHostname: me.hostname },
    );
  }
  if (candidates.some((c) => localAddrs.has(c.toLowerCase()))) {
    return new ControlError(
      'TRANSPORT_SEVERED_RISK',
      `Refused: "${host.name}" shares an address with the machine running control-mcp (${me.hostname}); powering it takes the server and every transport with it. This tool is for LAN boxes, not the control origin.`,
      { host: host.name, localHostname: me.hostname, localAddresses: me.addresses.map((a) => a.address) },
    );
  }
  return null;
}

// A bounded preview of the command's output appended to the tool-result TEXT line.
// structuredContent always carries the full stdout/stderr, but many clients show
// only the text, so without a preview a failed command teaches the caller nothing
// (just "exit 3"). On failure stderr leads; output is truncated rather than dropped.
// The param is the structural subset this needs, so both the SSH ExecResult and
// the adb AdbExecResult can share it — an adb command's stdout must not be any
// harder to see in the text view than an ssh command's.
export function outputPreview(res: { stdout: string; stderr: string; code: number | null }): string {
  const cap = 1200;
  const take = (s: string): string => (s.length > cap ? `${s.slice(0, cap)}…` : s);
  const so = res.stdout.trim();
  const se = res.stderr.trim();
  const parts: string[] = [];
  if (res.code !== 0 || se) {
    if (se) parts.push(`stderr: ${take(se)}`);
    if (so) parts.push(`stdout: ${take(so)}`);
  } else if (so) {
    parts.push(`stdout: ${take(so)}`);
  }
  return parts.length ? `\n${parts.join('\n')}` : '';
}

// key_rotate result shaping: every outcome is reported as measured, and the
// structured payload carries the engine outcome verbatim — a skipped,
// partial, or failed rotation is never presented as a completed one.
function keyRotateResult(hostName: string, o: RotateOutcome): CallToolResult {
  if (o.status === 'rotated') {
    return toolText(
      `key_rotate: rotated ${hostName} to ${o.keyId} (keygen draws: ${o.draws}); the previous active key is retired with a 30-day purge window`,
      { host: hostName, action: 'rotate', performed: true, outcome: o },
    );
  }
  if (o.status === 'skipped-young') {
    return toolText(
      `key_rotate: skipped ${hostName} — key ${o.keyId} is only ${o.ageDays}d old (rotate forces past the age gate, so this should not occur; reported honestly anyway)`,
      { host: hostName, action: 'rotate', performed: false, outcome: o },
    );
  }
  if (o.status === 'skipped-locked') {
    return toolText(
      `key_rotate: skipped ${hostName} — another rotation/purge holds ${o.lockPath}; nothing changed`,
      { host: hostName, action: 'rotate', performed: false, outcome: o },
    );
  }
  if (o.status === 'skipped-unmanaged') {
    return toolText(`key_rotate: skipped ${hostName} — ${o.reason}`, { host: hostName, action: 'rotate', performed: false, outcome: o });
  }
  return toolText(
    `key_rotate: FAILED ${hostName} at ${o.phase}: ${o.error}${o.orphanLineLeft ? ' — an orphan line may remain in the remote authorized_keys (flagged)' : ''}`,
    { host: hostName, action: 'rotate', performed: false, outcome: o },
  );
}

export function keyPurgeResult(hostName: string, o: PurgeOutcome): CallToolResult {
  if (o.status === 'purged') {
    return toolText(
      `key_rotate purge ${hostName}: ` + o.entries.map((e) => `${e.file} (${e.result})`).join(', '),
      { host: hostName, action: 'purge', performed: true, outcome: o },
    );
  }
  if (o.status === 'partial') {
    const bad = o.entries.filter((e) => e.result === 'failed');
    const good = o.entries.filter((e) => e.result !== 'failed');
    return toolText(
      `key_rotate purge ${hostName}: PARTIAL — failed: ${bad.map((e) => `${e.file}: ${e.phase}: ${e.detail}`).join('; ') || 'none'}; done: ${good.map((e) => `${e.file} (${e.result})`).join(', ') || 'none'}`,
      // performed must match reality: zero completed purges means nothing was
      // performed - "done: none" must never ship as performed: true.
      { host: hostName, action: 'purge', performed: good.length > 0, outcome: o },
    );
  }
  if (o.status === 'nothing-due') {
    return toolText(
      `key_rotate purge ${hostName}: nothing due — retired keys stay authorized until their purgeAt passes`,
      { host: hostName, action: 'purge', performed: false, outcome: o },
    );
  }
  if (o.status === 'skipped-locked') {
    return toolText(
      `key_rotate purge ${hostName}: skipped — another rotation/purge holds ${o.lockPath}; nothing changed`,
      { host: hostName, action: 'purge', performed: false, outcome: o },
    );
  }
  if (o.status === 'skipped-unmanaged') {
    return toolText(`key_rotate purge ${hostName}: skipped — ${o.reason}`, { host: hostName, action: 'purge', performed: false, outcome: o });
  }
  return toolText(`key_rotate purge ${hostName}: FAILED at ${o.phase}: ${o.error}`, { host: hostName, action: 'purge', performed: false, outcome: o });
}

interface RdpSessionState {
  host: string;
  attempted: boolean;
  connected: boolean;
  hwnd: number | null;
  lastError: string | null;
  updatedAt: number;
}

function hostMapOf(entries: readonly HostEntry[], cfg: ControlConfig | null): Record<string, ResolvedHost> {
  const map: Record<string, ResolvedHost> = {};
  for (const e of entries) map[e.name] = withConfigPassword(cfg, toResolvedHost(e));
  return map;
}

/**
 * An inline `password` credential lives in config.toml only — the store stays
 * refs-only (see the store.ts header) — so it is re-attached to the resolved
 * host at call time and never written to hosts.json. ssh.ts consumes
 * host.ssh.password after the env lookup; without this, the schema accepts a
 * credential the transport never sees. Runtime-created hosts have no config
 * entry and are returned untouched.
 */
function withConfigPassword(cfg: ControlConfig | null, resolved: ResolvedHost): ResolvedHost {
  const pw = cfg?.hosts.find((h) => h.name === resolved.name)?.ssh.password;
  return pw ? { ...resolved, ssh: { ...resolved.ssh, password: pw } } : resolved;
}

// msrdpex.ts exports no session manager, so the manager lives here, on top of the
// koffi functions msrdpex.ts does export. It never fakes a connect: state stays
// unconnected with the real lastError unless an input window is actually returned.
class RdpSessionManager {
  private states = new Map<string, RdpSessionState>();

  private fresh(hostName: string): RdpSessionState {
    return { host: hostName, attempted: false, connected: false, hwnd: null, lastError: 'no connect has been attempted for this host', updatedAt: 0 };
  }

  public snapshot(hostName: string): RdpSessionState {
    return this.states.get(hostName) ?? this.fresh(hostName);
  }

  public connect(host: ResolvedHost): RdpSessionState {
    const st = this.fresh(host.name);
    st.attempted = true;
    st.updatedAt = Date.now();
    st.lastError = null;
    let factory: ComObject | null = null;
    let instance: ComObject | null = null;
    try {
      // COM must be initialized on this thread before activating a class object,
      // or DllGetClassObject fails with CO_E_NOTINITIALIZED and the reported
      // cause is misleading. APTYPE_DONTCARE (0) is fine for our single-threaded use.
      // The apartment is process-lifetime BY DESIGN: CoUninitialize is exported
      // by msrdpex.ts but intentionally never called here — this thread outlives
      // every connect() caller, and uninitializing per connection would tear COM
      // down for any other work in flight. registerTools()'s dispose contract
      // therefore stops monitors and timers but deliberately does not touch COM.
      const ole = loadOle32();
      const init = ole.CoInitializeEx(null, 0);
      if (failed(init)) throw new Error(`CoInitializeEx -> ${hr(init)}`);
      const lib = loadMsRdpEx();
      const clsOut = Buffer.alloc(8);
      const cls = lib.DllGetClassObject(guidBuffer(CLSID_MsRdpClientNotSafeForScripting), guidBuffer(IID_IMsRdpExInstance), clsOut);
      if (failed(cls)) throw new Error(`DllGetClassObject(CLID MsRdpClientNotSafeForScripting) -> ${hr(cls)}`);
      const factoryPtr = clsOut.readBigUInt64LE(0);
      if (factoryPtr === 0n) {
        // S_OK with a null out-param would otherwise reach koffi.decode as address 0.
        throw new Error('DllGetClassObject(CLSID MsRdpClientNotSafeForScripting) returned S_OK with a null class-factory pointer');
      }
      factory = wrapCom(factoryPtr);
      instance = createInstanceViaFactory(factory.ptr, IID_IMsRdpExInstance);
      const winOut = Buffer.alloc(8);
      const win = lib.Instance_GetInputWindow(instance.ptr, winOut);
      if (failed(win)) throw new Error(`Instance_GetInputWindow on the never-connected control -> ${hr(win)}`);
      const hwnd = Number(winOut.readBigUInt64LE(0));
      if (!(hwnd >= 1)) throw new Error('Instance_GetInputWindow returned no window: this module does not export the MsRdpEx Set*/Connect calls, so no connection state is set and headless connect cannot open a window.');
      // Honest wording: an input window exists, but nothing here ever reached
      // Connected=1 (MsRdpEx hooks only attach inside real client processes).
      st.connected = false;
      // Query-then-release order, recorded honestly: st.hwnd captures the input
      // window obtained from Instance_GetInputWindow before the finally block
      // releases instance/factory. If the owning object later destroys that
      // window, the recorded handle dangles; consumers re-validate through their
      // own FFI calls (winsnapshot's GetWindowRect, PostMessageW's BOOL) and
      // fail with REMOTE_ERROR rather than acting on a dead handle. The
      // alternatives — keeping the instance alive for the session's lifetime, or
      // re-querying the window on every use — cannot be verified on this box
      // (MsRdpEx is not installed), so the degradation is documented rather than
      // papered over.
      st.hwnd = hwnd;
      st.lastError = 'control created with an input window, but no live RDP session: in-process hosting cannot connect (see README RDP section); use the axhost-on-target path for a real session.';
    } catch (err: unknown) {
      st.connected = false;
      st.hwnd = null;
      st.lastError = `MsRdpEx connect failed (control creation via DllGetClassObject, ${DLL_PATH_DEFAULT}): ${err instanceof Error ? err.message : String(err)}`;
    } finally {
      // Release what we own on every exit path so repeated attempts do not leak.
      try { instance?.release(); } catch { /* ignore */ }
      try { factory?.release(); } catch { /* ignore */ }
    }
    this.states.set(host.name, st);
    return st;
  }

  public disconnect(hostName: string): RdpSessionState {
    const st = { ...this.snapshot(hostName) };
    st.connected = false;
    st.hwnd = null;
    st.attempted = false;
    st.lastError = null;
    st.updatedAt = Date.now();
    this.states.set(hostName, st);
    return st;
  }
}

/**
 * The one audited route from caller input to an effect: zod validation (the
 * SDK validates against inputSchema), then safety.checkCommand inside
 * runChecked before any remote command, then every thrown ControlError maps to
 * toolError(code) and everything else to INTERNAL.
 */
export function createPipeline(
  server: McpServer,
  cfg: ControlConfig | null,
  ssh: SshTransport,
  opts: { hostsPath?: string; now?: () => number } = {},
) {
  const rdp = new RdpSessionManager();
  // Sticky host registry: config.toml is only a seed; membership and observed
  // facts live in the store so adding a machine needs no config edit and no
  // restart. Reachability bookkeeping rides on every ssh call and every probe.
  const store = new HostStore(opts.hostsPath ?? defaultHostsPath(), {
    now: opts.now,
    pruneAfterDays: (() => {
      const env = Number.parseInt(process.env.CONTROL_MCP_HOST_RETENTION_DAYS ?? '', 10);
      return Number.isFinite(env) && env > 0 ? env : undefined;
    })(),
  });
  if (cfg) {
    store.seedFromConfig(cfg.hosts);
    store.save();
  }
  const state: { events: EventMonitor; wake: WakeWatch; ops: PowerOps } = {
    events: new EventMonitor(ssh, { hosts: hostMapOf(store.all(), cfg) }),
    // One wake-watch and one power-cycle tracker per server: both own timers that
    // must be cleared on dispose, and both hold the "already in flight" guard that
    // stops an operator re-firing a wake or a shutdown while one is being observed.
    wake: new WakeWatch(),
    ops: new PowerOps(),
  };

  async function guarded(name: string, body: () => CallToolResult | Promise<CallToolResult>): Promise<CallToolResult> {
    try {
      return await body();
    } catch (err: unknown) {
      if (err instanceof ControlError) return toolError(err.code, err.message, err.detail, err.hint);
      return toolError('INTERNAL', `${name} failed: ${err instanceof Error ? err.message : String(err)}`, { tool: name });
    }
  }

  // Resolve a host reference against the sticky store. Referencing an unknown
  // address registers it (that is the "sticky" half); referencing it with
  // user@address[:port] also records the login form for next time.
  function requireHost(name?: string): ResolvedHost {
    let entry: HostEntry;
    try {
      entry = store.resolve(name, cfg?.defaultHost);
    } catch (err: unknown) {
      if (err instanceof HostResolveError) {
        throw new ControlError(err.code, err.message, err.detail, err.code === 'BAD_ARGS' ? 'Call host_registry (action "remember") with an address (and ssh user/credential refs) to register a machine, or reference it as user@address.' : undefined);
      }
      throw err;
    }
    return withConfigPassword(cfg, toResolvedHost(entry));
  }

  /** Record observed reachability for a resolved entry (ssh calls and probes). */
  function noteReachability(hostName: string, reachable: boolean): void {
    store.touch(hostName, reachable);
    store.save();
  }

  // Tools whose command dialect differs per OS refuse to guess: running linux
  // syntax against a windows box (or vice versa) is how "successful" nonsense
  // happens, so an unrecorded OS is a refusal, not a default.
  function requireOs(host: ResolvedHost, toolName: string): 'windows' | 'linux' {
    if (host.os === 'unknown') {
      throw new ControlError(
        'CAPABILITY_UNAVAILABLE',
        `host "${host.name}" has no recorded OS; ${toolName} must not guess the shell dialect. Record it with host_registry (action "remember", name="${host.name}", os="windows" or "linux").`,
        { host: host.name },
        `call host_registry (action "remember") with name="${host.name}" and os="windows" or os="linux"`,
      );
    }
    return host.os;
  }

  function define<S extends ZodRawShapeCompat>(name: string, description: string, shape: S, run: (args: ShapeOutput<S>) => CallToolResult | Promise<CallToolResult>): void {
    // SDK types the callback against InputArgs; our audited wrapper returns a
    // plain object literal that satisfies CallToolResult at runtime, so one
    // cast here bridges the generic indirection.
    const cb = async (args: ShapeOutput<S>) => guarded(name, () => run(args));
    server.registerTool(name, { description, inputSchema: shape }, cb as unknown as Parameters<McpServer['registerTool']>[2]);
  }

  function noArgs(name: string, description: string, run: () => CallToolResult | Promise<CallToolResult>): void {
    const cb = async () => guarded(name, run);
    server.registerTool(name, { description }, cb as unknown as Parameters<McpServer['registerTool']>[2]);
  }

  // ------------------------------------------------- merged action tools ----
  // One registered tool, many actions, ONE code path (lead ruling: no mode
  // flags). Members in, guarded wrapper out. The schema shape is always
  // { description?, args: <discriminated union on "action"> } — description
  // is the top-level FIRST key (the operator-facing intent line), optional in
  // the schema, and required per action by the refine below for state-changing
  // actions: a missing label is refused before the callback runs, naming the
  // field. The union is capped at 8 branches per tool (pinned by
  // test/tool-contract.test.ts); parameter-identical actions coalesce into one
  // enum-discriminator branch.
  type ActionMember = {
    actions: string[];
    fields: ZodRawShapeCompat;
    requiresDescription?: string[];
    // Erased at the dispatch boundary; definition sites stay typed through
    // actionMember<S> below (one audited cast, the same pattern define() uses).
    run: (args: { action: string } & Record<string, any>) => CallToolResult | Promise<CallToolResult>;
  };

  function actionMember<S extends ZodRawShapeCompat>(def: {
    actions: string[];
    fields: S;
    requiresDescription?: string[];
    run: (args: { action: string } & ShapeOutput<S>) => CallToolResult | Promise<CallToolResult>;
  }): ActionMember {
    return {
      actions: def.actions,
      fields: def.fields,
      requiresDescription: def.requiresDescription,
      run: def.run as ActionMember['run'],
    };
  }

  function registerActionTool(name: string, description: string, members: ActionMember[]): void {
    const byAction = new Map<string, ActionMember>();
    const options = members.map((m) => {
      for (const a of m.actions) {
        if (byAction.has(a)) throw new Error(`registerActionTool ${name}: action '${a}' is claimed by more than one member`);
        byAction.set(a, m);
      }
      return z.object({
        action: m.actions.length === 1 ? z.literal(m.actions[0] as string) : z.enum(m.actions as [string, ...string[]]),
        ...m.fields,
      });
    });
    const schema = z
      .object({
        description: z.string().max(200).optional().describe(INTENT_DESCRIPTION),
        args: z.discriminatedUnion('action', options as unknown as Parameters<typeof z.discriminatedUnion>[1]),
      })
      .superRefine((top, ctx) => {
        const action = (top.args as { action?: string } | undefined)?.action;
        if (action === undefined) return;
        const member = byAction.get(action);
        if (member?.requiresDescription?.includes(action) && !top.description) {
          ctx.addIssue({
            code: 'custom',
            path: ['description'],
            message: `description is required for action '${action}' (state-changing actions must be labelled)`,
          });
        }
      });
    const cb = async (top: { description?: string; args: unknown }) =>
      guarded(name, () => {
        const action = (top.args as { action?: string } | undefined)?.action;
        const member = action === undefined ? undefined : byAction.get(action);
        if (!member) throw new ControlError('INTERNAL', `${name}: no member registered for action '${String(action)}'`, {});
        return member.run(top.args as { action: string } & Record<string, any>);
      });
    server.registerTool(name, { description, inputSchema: schema }, cb as unknown as Parameters<McpServer['registerTool']>[2]);
  }

  // The one audited route from caller input to an effect: zod validation (the
  // SDK validates against inputSchema), then safety.checkCommand inside
  // runChecked before any remote command, then every thrown ControlError maps to
  // toolError(code) and everything else to INTERNAL.
  async function safetyGate(host: ResolvedHost, toolName: string, command: string, override?: string): Promise<void> {
    if (override === 'sever-transport') {
      console.error(`AUDIT control-mcp: ${toolName} on host=${host.name} ran with override=sever-transport: ${JSON.stringify(command)}`);
    }
    const refuseSelfSevering = cfg?.safety.refuseSelfSevering ?? true;
    const guard = checkCommand(command, { refuseSelfSevering, transport: 'ssh', platform: host.os });
    if (!guard.allowed && override !== 'sever-transport') {
      throw new ControlError(guard.code ?? 'TRANSPORT_SEVERED_RISK', guard.reason ?? 'Refused by the safety gate.', { tool: toolName, host: host.name, command });
    }
  }

  async function runChecked(host: ResolvedHost, toolName: string, command: string, timeoutMs: number, override?: string): Promise<ExecResult> {
    await safetyGate(host, toolName, command, override);
    try {
      const result = await ssh.exec(host, host.address, command, { timeoutMs });
      noteReachability(host.name, true);
      return result;
    } catch (err: unknown) {
      // AUTH_FAILED/TIMEOUT/etc. still prove the box answered; only a
      // unreachable transport counts as "not seen".
      const reachable = !(err instanceof ControlError && err.code === 'HOST_UNREACHABLE');
      noteReachability(host.name, reachable);
      throw err;
    }
  }

  // The self-target refusal logic lives at module scope (selfTargetRefusal):
  // power() and the power tool's boundary checks share one source of truth.

  async function power(host: ResolvedHost, kind: 'reboot' | 'shutdown', timeoutMs: number, force = false): Promise<{ command: string; result: ExecResult; note: string }> {
    const os = requireOs(host, `host_${kind}`);
    // Belt-and-braces: the power tool checks at its boundary too; this guard
    // protects every other caller of power().
    const refusal = selfTargetRefusal(host);
    if (refusal !== null) throw refusal;
    // force maps per OS, and only where the platform has the concept: Windows /f
    // closes apps that would otherwise hold the transition open forever (measured:
    // an unforced shutdown on a laptop sat pending indefinitely, refusing even
    // abort and a later forced reboot); Linux --force skips the clean-down, which
    // polkit may refuse to a non-admin SSH session.
    const command = os === 'windows'
      ? (kind === 'reboot' ? `shutdown /r /t 5${force ? ' /f' : ''}` : `shutdown /s /t 5${force ? ' /f' : ''}`)
      : (kind === 'reboot' ? `systemctl reboot${force ? ' --force' : ''}` : `systemctl poweroff${force ? ' --force' : ''}`);
    const result = await runChecked(host, `host_${kind}`, command, timeoutMs);
    const note = os === 'linux'
      ? `linux path used ${command}; the safety gate does not flag those, so no transport-sever override was needed.${force ? ' --force skips the clean-down and polkit may demand an admin for it.' : ''}`
      : `windows shutdown schedule starts in 5s${force ? ' and forces running apps closed' : ''}; the SSH channel may close when the box powers down.`;
    return { command, result, note };
  }

  function rdpWindowHwnd(hostName: string): number {
    // Prefer the hwnd this host's rdp_connect recorded; a machine-wide class
    // lookup is only safe when exactly one such window exists, or two hosts'
    // sessions would trade inputs.
    const st = rdp.snapshot(hostName);
    if (st.hwnd) return st.hwnd;
    const host = cfg?.hosts.find((h) => h.name === hostName);
    if (!host || (!host.rdp && !host.capabilities.rdp)) {
      throw new ControlError('BAD_ARGS', `no RDP window for host "${hostName}": it has no rdp configured and rdp_connect recorded nothing. Run host_probe (action "status") to see whether RDP is refused by policy.`, { host: hostName });
    }
    const matches = findAllWindows({ className: 'AxHostWindow' });
    if (matches.length === 1) return matches[0];
    if (matches.length > 1) {
      throw new ControlError('BAD_ARGS', `${matches.length} RDP windows are open and none is recorded for host "${hostName}"; rdp_* tools refuse to guess which session to drive. Connect through this server (rdp_connect) so the window handle is tracked per host.`, { host: hostName, candidates: matches });
    }
    throw new ControlError('BAD_ARGS', 'no RDP window to act on: no "AxHostWindow" window is open and rdp_connect has not recorded an hwnd for this host. Run rdp_connect first, and host_probe (action "status") to see whether RDP is refused by policy.', { host: hostName });
  }

  async function listenCdpGuarded(ifaceIndex: number, timeoutMs: number): Promise<CdpNeighbor[] | null> {
    // Hard bound: the powershell listener self-kills at +5 s; +10 s is the outer
    // safety net so this tool call can never run away past ~60 s.
    return await new Promise<CdpNeighbor[] | null>((resolve) => {
      const timer = setTimeout(() => resolve(null), Math.min(timeoutMs, 50000) + 10000);
      void (async () => {
        try {
          resolve(await listenCdpWindows(ifaceIndex, timeoutMs));
        } catch {
          resolve(null);
        } finally {
          clearTimeout(timer);
        }
      })();
    });
  }

  return { define, noArgs, actionMember, registerActionTool, safetyGate, runChecked, power, requireHost, requireOs, rdp, store, get events() { return state.events; }, setEvents(m: EventMonitor) { state.events = m; }, get wakeWatch() { return state.wake; }, get powerOps() { return state.ops; }, rdpWindowHwnd, listenCdpGuarded };
}

// POSIX single-quote escaping: wrap in '...' and turn each embedded ' into '\''.
// Nothing inside single quotes is expanded by the shell, so a remotePath like
// /tmp/$(reboot) or /tmp/`reboot` is matched as a literal name, never executed.
function shSingleQuote(value: string): string {
  return `'${value.split("'").join(`'\\''`)}'`;
}

async function refuseExistingRemote(p: { runChecked: (h: ResolvedHost, t: string, c: string, ms: number, o?: string) => Promise<ExecResult> }, h: ResolvedHost, remotePath: string): Promise<void> {
  // Exit code 0 means exists. Windows paths may not contain a double quote, so
  // reject rather than strip one (stripping would probe a different path than the
  // one we are about to write). POSIX uses single-quote escaping — no expansion.
  let probe: string;
  if (h.os === 'windows') {
    if (remotePath.includes('"')) {
      throw new ControlError('BAD_ARGS', `remotePath for a Windows host cannot contain a double quote: ${remotePath}`, { remotePath, host: h.name });
    }
    probe = `cmd /c "if exist \\"${remotePath}\\" (exit 0) else (exit 1)"`;
  } else {
    probe = `test -e ${shSingleQuote(remotePath)}`;
  }
  let exists = false;
  try {
    const res = await p.runChecked(h, 'file_exists_check', probe, 15000);
    exists = res.code === 0;
  } catch {
    // Unprovable destination: do not claim it is absent. Proceed — the transfer
    // itself reports real errors — but leave a trace so an overwrite-after-a-
    // failed-probe is discoverable rather than silent.
    console.error(`control-mcp: could not pre-check remote destination ${remotePath} on ${h.name}; proceeding, the transfer will report real errors.`);
  }
  if (exists) {
    throw new ControlError('BAD_ARGS', `Remote destination already exists: ${remotePath} on ${h.name}. Pass overwrite:true to replace it.`, { remotePath, host: h.name });
  }
}

function formatEvent(e: SystemEvent): string {
  return `${e.host} [${e.level}] ${e.category}: ${e.summary}`;
}

// Windows mandatory-integrity levels are ORDERED SIDs: Low 4096 < Medium
// 8192 < High 12288 <= System 16384. High and System are both privileged;
// an equality test against High alone misreports a ps-sshd SYSTEM session
// (S-1-16-16384) as standard-integrity - inverted, in the dangerous
// direction. Returns null when no S-1-16-* label is present; 'not measured'
// stays the caller's decision.
export function windowsIntegrityLabel(stdout: string): string | null {
  let max = -1;
  for (const m of stdout.matchAll(/S-1-16-(\d+)/g)) max = Math.max(max, Number.parseInt(m[1], 10));
  if (max < 0) return null;
  if (max >= 16384) return 'elevated-system-integrity';
  if (max >= 12288) return 'elevated-high-integrity';
  const level = max >= 8192 ? 'medium' : max >= 4096 ? 'low' : `integrity-${max}`;
  return `${level}-integrity (NOT elevated; admin effect needs an elevated session token on the target)`;
}

// Single source of truth for "is this privilege string elevated?". The old
// consumer check `includes('elevated')` matched the substring inside
// "NOT elevated" and inverted the failure hint for standard-integrity
// sessions (a working operation was told the token was elevated).
export function isPrivileged(privilege: string): boolean {
  return privilege.startsWith('elevated') || privilege === 'root';
}

// Measure the effective privilege of the SSH account so admin-style tools can
// report what a command actually ran with (Windows: the session's
// mandatory-integrity label against the High/System thresholds; Linux:
// uid 0). Read-only, and 'not measured' on any doubt.
async function measurePrivilege(
  run: (h: ResolvedHost, toolName: string, command: string, timeoutMs: number) => Promise<ExecResult>,
  h: ResolvedHost,
): Promise<string> {
  const probeCmd = h.os === 'windows' ? 'whoami /groups' : 'id -u';
  let privilege = 'not measured (introspection unavailable)';
  try {
    const probe = await run(h, 'admin_exec_probe', probeCmd, 15000);
    if (h.os === 'windows') {
      privilege = windowsIntegrityLabel(probe.stdout) ?? 'not measured (introspection unavailable)';
    } else {
      const uid = probe.stdout.trim();
      if (uid === '0') privilege = 'root';
      else if (/^\d+$/.test(uid)) privilege = `non-root (uid ${uid}; sudo may still work if passwordless)`;
    }
  } catch {
    /* probe failures never block the actual command; privilege stays 'not measured' */
  }
  return privilege;
}

export function registerTools(server: McpServer, cfg: ControlConfig | null, ssh: SshTransport): () => void {
  const p = createPipeline(server, cfg, ssh);
  const store = p.store;

  // ---------------------------------------------------------------- hosts --
  // host_registry: the registry-SCOPED store operations (list / remember /
  // forget) — no host resolution happens here. The persisted operator note
  // lives at args.description on the `remember` member — the same
  // HostEntry.description field as before the merge, so the on-disk record
  // format is unchanged; the tool-level description above is the intent line,
  // like every other tool. `forget` stays confirm-free on purpose: it removes
  // metadata, and a config.toml seed re-adds the entry on next startup.
  p.registerActionTool(
    'host_registry',
    'Registry operations for the sticky host store — no host resolution; these act on the store itself. list: the registry (name, addresses, os, observed identity facts, ssh user/credential refs, source config|runtime|tool, last seen) and never any secrets; seeded from config.toml at startup, entries untouched for 30 days are pruned. remember: register or update one entry without touching config.toml or restarting — address (required only when creating), optional name/aliases, os, ssh user/port/key-path/password-ENV-NAME (never the secret), observed hostname/LAN IP/MAC, the operator classification (the args.description free text is the note persisted on the host record — not a call-purpose label — plus usage=production|development|workstation; an UNCLASSIFIED host is listed and treated as production everywhere), and retention policy; NEW entries default to pinned=true (pass pinned=false for the decay schedule, global 30 days unless retentionDays overrides); updating an existing entry: omit address and pass name (or an alias/address) plus whichever fields change — omitted fields are kept. forget: removes an entry WITHOUT confirmation — it is metadata, recoverable by restart while the machine is still declared in config.toml seeds (a seed re-adds it on next startup). Later host-scoped calls resolve by name, address, or alias.',
    [
      p.actionMember({
        actions: ['list'],
        fields: {},
        run: () => {
          const entries = store.all();
          if (entries.length === 0) {
            return toolText(
              'no hosts known yet: reference a machine (host="user@address" on any host tool) or call host_registry (action "remember"); config.toml hosts are seeded at startup',
              { hosts: [] },
            );
          }
          const summary = entries.map((e) => {
            const last = e.lastSeen ?? e.lastProbe ?? e.firstSeen;
            const ageDays = (Date.now() - last) / 86400000;
            const window = e.retentionDays ?? store.pruneAfterDays;
            return {
              name: e.name,
              address: e.address,
              alternateAddresses: e.alternateAddresses,
              aliases: e.aliases,
              os: e.os ?? null,
              hostname: e.hostname ?? null,
              lanIp: e.lanIp ?? null,
              mac: e.mac ?? null,
              description: e.description ?? null,
              usage: hostUsageOf(e).usage,
              usageDeclared: hostUsageOf(e).explicit,
              sshUser: e.ssh?.user ?? null,
              sshPort: e.ssh?.port ?? 22,
              sshCredentialRef: e.ssh?.privateKeyPath ?? (e.ssh?.passwordEnv ? `env:${e.ssh.passwordEnv}` : null),
              rdpConfigured: Boolean(e.rdp),
              source: e.source,
              pinned: e.pinned === true,
              retentionDays: e.pinned === true ? null : (e.retentionDays ?? store.pruneAfterDays),
              daysUntilDecay: e.pinned === true ? null : Math.max(0, Math.ceil(window - ageDays)),
              lastSeen: e.lastSeen ?? null,
              lastReachable: e.lastReachable ?? null,
            };
          });
          const undeclared = summary.filter((h) => !h.usageDeclared).map((h) => h.name);
          return toolText(
            summary
              .map(
                (h) =>
                  `${h.name} ${h.address} os=${h.os ?? '?'} usage=${h.usage}${h.usageDeclared ? '' : '*'}${h.description ? ` "${h.description}"` : ''} ssh-user=${h.sshUser ?? '-'} source=${h.source} ${h.pinned ? 'pinned' : `decays in ${h.daysUntilDecay}d`} lastSeen=${h.lastSeen ? new Date(h.lastSeen).toISOString() : 'never'} reachable=${h.lastReachable ?? 'unknown'}`,
              )
              .join('\n') +
              (undeclared.length > 0
                ? `\n* usage UNSET for: ${undeclared.join(', ')} — assumed production (the restrictive reading). Classify with host_registry (action "remember", name=..., usage=development|workstation) so an assistant knows what it may touch.`
                : ''),
            { hosts: summary, usageUndeclared: undeclared },
          );
        },
      }),
      p.actionMember({
        actions: ['remember'],
        fields: {
          address: z.string().min(1).optional().describe('IP or hostname; required to create a new entry'),
          name: z.string().optional().describe('Canonical name (default: sanitized address when creating)'),
          aliases: z.array(z.string()).optional(),
          os: z.enum(['windows', 'linux']).optional(),
          user: z.string().optional().describe('ssh user'),
          port: z.number().int().min(1).max(65535).optional(),
          privateKeyPath: z.string().optional(),
          passwordEnv: z.string().regex(/^[A-Z0-9_]+$/, 'passwordEnv must be an UPPER_SNAKE_CASE environment variable name').optional(),
          hostname: z.string().optional(),
          lanIp: z.string().optional(),
          mac: z.string().optional(),
          description: z
            .string()
            .max(HOST_DESCRIPTION_MAX)
            .optional()
            .describe(`Free-text note persisted on the host record and shown on every status surface, e.g. "Development Linux Inference Server (CUDA)" (max ${HOST_DESCRIPTION_MAX} chars). Describes WHAT THIS HOST IS for operators — not what a call or session is doing: call-purpose text does not belong here; it is stored verbatim and read by every later status query.`),
          usage: z
            .enum(HOST_USAGES)
            .optional()
            .describe('What this machine is for. An UNSET host is treated as production, so classify the boxes you want an assistant to test on freely'),
          alternateAddresses: z.array(z.string()).optional(),
          pinned: z.boolean().optional().describe('true = exempt from decay pruning (default for new entries); false = decays per retentionDays/global window'),
          retentionDays: z.number().int().min(1).max(3650).optional().describe('Per-entry decay window in days (default: store-wide window, 30)'),
        },
        run: (args) => {
          // F6: a leading dash in the address would later be parsed as a flag by
          // anything that feeds it to a command line; refuse at the door.
          if (args.address !== undefined && args.address.startsWith('-')) {
            throw new ControlError(
              'BAD_ARGS',
              `address must not start with "-": ${args.address}`,
              { address: args.address },
              'pass a bare IP or hostname; a leading dash can be parsed as a command-line flag by later probes',
            );
          }
          const existing = (args.name ? store.get(args.name) : undefined) ?? (args.address ? store.get(args.address) : undefined);
          if (!existing && !args.address) {
            return toolError(
              'BAD_ARGS',
              'host_registry (action "remember") needs address= to create a new entry; to update an existing one pass name= (or an alias/address) instead',
              { knownHosts: store.all().map((e) => e.name) },
              'call host_registry (action "list") to see known entries, then host_registry (action "remember", name=..., ...) to update one',
            );
          }
          const name = args.name?.trim() || existing?.name || sanitizeHostName(args.address ?? '');
          // The zod enum is the client-facing boundary; this is the one that matters
          // for what gets STORED. A half-classified machine is worse than an
          // unclassified one: the reader of a bogus value cannot tell it was a typo,
          // and a reload silently demotes it to the default. Refuse with the list.
          if (args.usage !== undefined && !HOST_USAGES.includes(args.usage)) {
            throw new ControlError(
              'BAD_ARGS',
              `usage must be one of ${HOST_USAGES.join(', ')}; got ${JSON.stringify(args.usage)}`,
              { name, usage: args.usage, allowed: [...HOST_USAGES] },
              'host_registry does not guess a classification. An unclassified host is read as production, so name the one that applies; use host_registry (action "list") to see what is already recorded.',
            );
          }
          if (args.description !== undefined && args.description.length > HOST_DESCRIPTION_MAX) {
            throw new ControlError(
              'BAD_ARGS',
              `description must be at most ${HOST_DESCRIPTION_MAX} characters (got ${args.description.length})`,
              { name, length: args.description.length },
              'this note is echoed on every status surface, so it is capped on purpose: keep the one line that tells an assistant what the machine is, and leave the long version in your hardware docs',
            );
          }
          const entry = store.upsert({
            name,
            ...(args.address ? { address: args.address.trim() } : {}),
            aliases: args.aliases,
            os: args.os,
            ssh: {
              ...(args.user !== undefined ? { user: args.user } : {}),
              ...(args.port !== undefined ? { port: args.port } : {}),
              ...(args.privateKeyPath !== undefined ? { privateKeyPath: args.privateKeyPath } : {}),
              ...(args.passwordEnv !== undefined ? { passwordEnv: args.passwordEnv } : {}),
            },
            hostname: args.hostname,
            lanIp: args.lanIp,
            mac: args.mac,
            description: args.description,
            usage: args.usage,
            alternateAddresses: args.alternateAddresses,
            pinned: args.pinned !== undefined ? args.pinned : existing ? existing.pinned : true,
            retentionDays: args.retentionDays,
            source: 'tool',
          });
          store.save();
          // STORE-1r visibility: when the address changed, the store dropped the
          // observed facts measured at the old address. Surface that in the result
          // (the caller's window) rather than leaving it only in the server log.
          const droppedObservedFacts = (['hostname', 'lanIp', 'mac'] as const).filter(
            (f) => existing !== undefined && existing[f] !== undefined && entry[f] === undefined,
          );
          const addressChanged =
            existing !== undefined && args.address !== undefined && entry.address.toLowerCase() !== existing.address.toLowerCase();
          let changeNote = '';
          if (addressChanged) {
            changeNote =
              droppedObservedFacts.length > 0
                ? `; address changed ${existing.address} -> ${entry.address}: dropped observed fact(s) ${droppedObservedFacts.join(', ')} measured at the old address - re-record with host_registry (action "remember") if still accurate`
                : `; address changed ${existing.address} -> ${entry.address}`;
          }
          const policy = entry.pinned
            ? 'pinned (kept until host_registry (action "forget") removes it)'
            : `decaying after ${entry.retentionDays ?? 'store-wide'} day(s) without contact`;
          return toolText(
            `${existing ? 'updated' : 'remembered'} ${entry.name} -> ${entry.address} (user=${entry.ssh?.user ?? '-'}, port=${entry.ssh?.port ?? 22}, os=${entry.os ?? 'unknown'}); ${hostClassification(entry)}; ${policy}; ${store.all().length} known host(s)${changeNote}`,
            { entry, classification: hostUsageOf(entry), addressChanged, droppedObservedFacts: [...droppedObservedFacts] },
          );
        },
      }),
      p.actionMember({
        actions: ['forget'],
        fields: {
          name: z.string().min(1).describe('Entry name, alias, or address to forget'),
        },
        run: ({ name }) => {
          const entry = store.get(name);
          if (!entry) return toolError('BAD_ARGS', `no known host matches "${name}"`, { knownHosts: store.all().map((e) => e.name) });
          store.remove(entry.name);
          store.save();
          return toolText(`forgot ${entry.name} (${entry.address}); ${store.all().length} known host(s)`, { removed: entry.name });
        },
      }),
    ],
  );

  // host_probe: three actions, two scopes — `status` and `metrics` resolve ONE
  // machine via requireHost; `overview` sweeps every known entry and takes no
  // host parameter. Unit 5 folded the old registry-wide `status` tool in here
  // (body verbatim, minus its host-narrowing parameter); the bare word "status"
  // now means the per-host action, never the registry-wide sweep.
  p.registerActionTool(
    'host_probe',
    'Probe one host over every configured interface (ping, tcp/22, tcp/3389, Windows RDP policy) and report the honest verdict for each transport, including the exact reason RDP is refused. It separates HOST reachability (does anything answer ping / ARP) from SSH-SERVICE reachability: a refused or filtered port on a pinging host means the box is UP and only the SSH daemon is down, NOT that you should try to wake it. Run this before any RDP tool when you do not know why a box will not connect. The metrics action is one SSH exec returning a normalized system snapshot for the host: hostname, uptime, load average, cpu count, memory and swap, per-mount disk usage, and the top processes by memory. Linux reads /proc plus df -P and ps; Windows runs one encoded PowerShell script over Get-CimInstance. Every field a source cannot give is null with a matching note in warnings — never a guess (no MemAvailable means no memUsed; Windows has no load average and no per-process CPU%). Sizes are DECIMAL MB/GB (10^6 bytes), not MiB. The overview action sweeps EVERY known (or recently seen) machine — cached identity facts (hostname, OS, LAN IP, MAC) plus a fresh short TCP connect to each ssh port, power implication, and age since last contact. Read-only; probes are short TCP connects, never logins. Do not confuse the two overview-shaped actions: `status` probes ONE named host deeply over every interface; `overview` sweeps every registry entry with one short probe each and takes NO host parameter.',
    [
      p.actionMember({
        actions: ['status'],
        fields: {
          host: z.string().optional().describe('Host name or address (default when only one host is configured)'),
        },
        run: async ({ host }) => {
          const h = p.requireHost(host);
          const status = await probeHost(h, ssh);
          const pick = pickInterface(h.address, h.alternateAddresses, status.interfaces);
          const rd = status.rdp;
          const iface = Object.entries(status.interfaces).map(([a, ok]) => `${a}: ping ${ok ? 'ok' : 'failed'}`).join('; ');
          const degradedNote = pick?.degraded ? ` (via alternate ${pick.address}; the primary ${h.address} did not answer)` : '';
          const upAddrs = Object.entries(status.interfaces).filter(([, ok]) => ok).map(([a]) => a);
          const st = status.ssh.state;
          const sshLine =
            st === 'ready'
              ? `ssh: READY — service listening and authenticating (user=${status.ssh.user})`
              : st === 'auth'
                ? `ssh: LISTENING but not authenticated (user=${status.ssh.user}): the port is open and the daemon answered; fix the key/password, the host is up`
                : st === 'listening'
                  ? `ssh: LISTENING — :${h.ssh.port ?? 22} is open and the daemon answered, but the SSH handshake did not complete (the service is still starting up, or a key-exchange/host-key algorithm mismatch). The box is UP and the service is answering — do NOT wake it; retry shortly, and treat it as a config problem only if it persists`
                  : st === 'refused'
                  ? `ssh: NOT LISTENING — the host is UP (it answered and refused the TCP connect on :${h.ssh.port ?? 22}); the SSH service is stopped or not started yet (common seconds after boot). Do NOT try to wake this box`
                  : st === 'filtered'
                    ? `ssh: NO RESPONSE — the host answers ping but :${h.ssh.port ?? 22} timed out/reset (service down or firewalled-to-drop). The box itself is reachable`
                    : st === 'down'
                      ? unreachableSshNote()
                      : `ssh: probe error: ${status.ssh.error ?? 'unknown'}`;
          return toolText(
            `host ${status.name} via ${status.address}${degradedNote}\n` +
            `classification: ${hostClassification(h)}\n` +
            `host: ${status.hostUp ? 'UP' : 'DOWN'} (${upAddrs.length ? `pinged ${upAddrs.join(', ')}` : 'no interface answered'})\n` +
            `interfaces: ${iface || 'none probed'}\n` +
            sshLine + '\n' +
            `rdp: ${rd.available ? 'prerequisites present (NOT a verified session)' : 'refused'} -- ${rd.reason}`,
            { status, rdpVerdict: rd, interfacePick: pick, classification: usageOfResolvedHost(h), description: h.description ?? null },
          );
        },
      }),
      p.actionMember({
        actions: ['metrics'],
        fields: {
          host: z.string().optional(),
          timeoutMs: z.number().int().min(100).max(120000).default(30000),
        },
        run: async ({ host, timeoutMs }) => {
          const h = p.requireHost(host);
          const os: 'windows' | 'linux' = h.os === 'windows' ? 'windows' : 'linux';
          const res = await p.runChecked(h, 'host_probe', buildMetricsCommand(os), timeoutMs);
          const metrics = os === 'windows' ? parseWindowsMetrics(extractJson(res.stdout)) : parseLinuxMetrics(res.stdout);
          // The Linux command is joined with ';' so its exit code is head's: a
          // non-zero exit (or a timeout) deserves a note, never a silent pass.
          if (res.code !== 0) metrics.warnings.push(`snapshot may be partial (exit ${res.code ?? 'not reported'})`);
    
          // Text built ONLY from non-null fields; every number on it is the
          // structured object's own value (/1024 for GB) — no extra precision.
          const gb = (mb: number): string => (mb / 1024).toFixed(1);
          const pair = (used: number | null, total: number | null): string | null =>
            total === null ? null : used === null ? `${gb(total)} GB total` : `${gb(used)}/${gb(total)} GB`;
          const fmtUp = (sec: number): string => {
            const s = Math.floor(sec);
            const d = Math.floor(s / 86400);
            const hr = Math.floor((s % 86400) / 3600);
            const mn = Math.floor((s % 3600) / 60);
            return d > 0 ? `${d}d ${hr}h` : hr > 0 ? `${hr}h ${mn}m` : mn > 0 ? `${mn}m` : `${s}s`;
          };
          const line = [`${h.name} (${os}):`];
          line.push(`up ${metrics.uptimeSec === null ? '-' : fmtUp(metrics.uptimeSec)}`);
          line.push(`load ${metrics.loadAvg === null ? '-' : metrics.loadAvg.map((v) => v.toFixed(2)).join(' ')}`);
          line.push(`cpu ${metrics.cpuCount ?? '-'}`);
          line.push(`mem ${pair(metrics.memUsedMb, metrics.memTotalMb) ?? '-'}`);
          const swap = pair(metrics.swapUsedMb, metrics.swapTotalMb);
          if (swap !== null) line.push(`swap ${swap}`);
          for (const d of metrics.disks) {
            const t = pair(d.usedMb, d.totalMb);
            line.push(t ? `${d.mount} ${t}${d.usedPct === null ? '' : ` (${d.usedPct}%)`}` : `${d.mount} size not measured`);
          }
          const shown = metrics.topProcesses.slice(0, 3);
          if (shown.length > 0) {
            const more = metrics.topProcesses.length > shown.length ? ` (showing ${shown.length} of ${metrics.topProcesses.length})` : '';
            line.push(`top: ${shown.map((pr) => `${pr.name}${pr.memMb === null ? '' : ` ${gb(pr.memMb)} GB`}`).join(', ')}${more}`);
          }
          const notes =
            (metrics.warnings.length ? `\nwarnings: ${metrics.warnings.join('; ')}` : '') +
            (res.truncated ? '\n[remote output was truncated at 2 MiB; this snapshot is incomplete]' : '') +
            (res.timedOut ? '\n[timeout: TERM was requested; the remote command may still be running]' : '');
          return toolText(`${line.join(', ')}${notes}`, { host: h.name, ...metrics });
        },
      }),
      p.actionMember({
        // Unit 5: the old registry-wide `status` tool, body verbatim minus its
        // host-narrowing parameter — overview always sweeps every known entry.
        actions: ['overview'],
        fields: {},
        run: async () => {
          const entries = store.all();
          if (entries.length === 0) {
            return toolText('no hosts known yet: reference a machine (host="user@address") or call host_registry (action "remember")', { entries: [] });
          }
          const rows = await Promise.all(
            entries.map(async (e) => {
              const port = e.ssh?.port ?? 22;
              let sshOpen = false;
              try {
                sshOpen = (await probeTcp(e.address, port, 1500)).open;
              } catch {
                sshOpen = false;
              }
              store.touch(e.name, sshOpen);
              const last = e.lastSeen ?? e.lastProbe ?? e.firstSeen;
              return {
                name: e.name,
                address: e.address,
                os: e.os ?? 'unknown',
                hostname: e.hostname ?? null,
                lanIp: e.lanIp ?? null,
                mac: e.mac ?? null,
                description: e.description ?? null,
                usage: hostUsageOf(e).usage,
                usageDeclared: hostUsageOf(e).explicit,
                sshPort: port,
                sshUser: e.ssh?.user ?? null,
                credsRecorded: Boolean(e.ssh?.privateKeyPath || e.ssh?.passwordEnv || e.ssh?.user),
                sshReachableNow: sshOpen,
                power: sshOpen ? 'reachable (ssh port answered; power on implied)' : 'unreachable (power state not measured)',
                pinned: e.pinned === true,
                retentionDays: e.pinned === true ? null : (e.retentionDays ?? store.pruneAfterDays),
                lastSeen: e.lastSeen ? new Date(e.lastSeen).toISOString() : null,
                daysSinceContact: Math.round((Date.now() - last) / 86400000),
                source: e.source,
              };
            }),
          );
          store.save();
          const unclassified = rows.filter((r) => !r.usageDeclared).map((r) => r.name);
          return toolText(
            rows
              .map(
                (r) =>
                  `${r.name} ${r.address} os=${r.os} usage=${r.usage}${r.usageDeclared ? '' : '*'}${r.description ? ` "${r.description}"` : ''} ssh=${r.sshReachableNow ? 'OPEN' : 'closed/unreachable'} power=${r.power} lastSeen=${r.lastSeen ?? 'never'} (${r.daysSinceContact}d ago)`,
              )
              .join('\n') +
              (unclassified.length > 0
                ? `\n* usage UNSET for: ${unclassified.join(', ')} — assumed production (the restrictive reading). Classify with host_registry (action "remember", name=..., usage=development|workstation) so an assistant knows what it may touch.`
                : ''),
            { generatedAt: new Date().toISOString(), pruneAfterDays: 30, entries: rows, usageUndeclared: unclassified },
          );
        },
      }),
    ],
  );

  // ---------------------------------------------------------------- command --
  p.define(
    'exec',
    'Run a shell command on a host over SSH and report stdout/stderr/exit code/truncation; commands that would stop the service carrying the live transport are refused with TRANSPORT_SEVERED_RISK unless override is "sever-transport".',
    {
      description: z.string().min(1).max(200).describe(INTENT_DESCRIPTION),
      host: z.string().optional().describe('Host name or address'),
      command: z.string().min(1).describe('Shell command for the host platform'),
      timeoutMs: z.number().int().min(100).max(120000).default(30000).describe('Kill the command after this many ms'),
      override: z.enum(['sever-transport']).optional().describe('Set to "sever-transport" to run a command the safety gate refused'),
    },
    async ({ host, command, timeoutMs, override }) => {
      const h = p.requireHost(host);
      const res = await p.runChecked(h, 'exec', command, timeoutMs, override);
      return toolText(
        `exec ${h.name}: ${exitLabel(res)}${res.truncated ? ' [output truncated at the 2 MiB transport cap — the remaining bytes were dropped and are NOT available elsewhere in this result; re-run piping to e.g. "tail -c 2097152" or redirect to a file]' : ''}${outputPreview(res)}`,
        { host: h.name, address: h.address, command, stdout: res.stdout, stderr: res.stderr, exitCode: res.code, signal: res.signal, truncated: res.truncated, timedOut: res.timedOut, connectionLost: res.connectionLost ?? false, durationMs: res.durationMs },
      );
    },
  );

  p.define(
    'admin_exec',
    'Run a command over SSH expecting administrator effect. Elevation is NOT faked or added: control-mcp runs the command on the same SSH connection and first measures the effective privilege of that account (Windows: the session mandatory-integrity label - High S-1-16-12288 or System S-1-16-16384 both count as elevated; Linux: whether uid is 0). If the account is not privileged the command still runs with whatever rights it has and access-denied comes back from the target. Same safety gate as exec; there is no runas/UAC wrapper.',
    {
      description: z.string().min(1).max(200).describe(INTENT_DESCRIPTION),
      host: z.string().optional().describe('Host name or address'),
      command: z.string().min(1).describe('Shell command for the host platform'),
      timeoutMs: z.number().int().min(100).max(120000).default(30000),
      override: z.enum(['sever-transport']).optional().describe('Set to "sever-transport" to run a command the safety gate refused'),
    },
    async ({ host, command, timeoutMs, override }) => {
      const h = p.requireHost(host);
      // Measure the effective privilege of the SSH account so the result says
      // what the command actually ran with (never assume elevation).
      const privilege = await measurePrivilege((hh, tt, cc, mm) => p.runChecked(hh, tt, cc, mm), h);
      const res = await p.runChecked(h, 'admin_exec', command, timeoutMs, override);
      return toolText(
        `admin_exec ${h.name}: ${exitLabel(res)} [effective privilege: ${privilege}]${res.truncated ? ' [output truncated at the 2 MiB transport cap — the remaining bytes were dropped and are NOT available elsewhere in this result; re-run piping to e.g. "tail -c 2097152" or redirect to a file]' : ''}${outputPreview(res)}`,
        { host: h.name, address: h.address, command, privilege, stdout: res.stdout, stderr: res.stderr, exitCode: res.code, signal: res.signal, truncated: res.truncated, timedOut: res.timedOut, connectionLost: res.connectionLost ?? false, durationMs: res.durationMs },
      );
    },
  );

  // ------------------------------------------------------- windows controls --
  // Firewall / Defender / Update over SSH PowerShell. Every mutation reads the
  // affected setting back and reports the effective privilege, so a success is
  // always measured and a token that cannot elevate is reported, not hidden.
  const winPriv = (h: ResolvedHost) => measurePrivilege((hh, tt, cc, mm) => p.runChecked(hh, tt, cc, mm), h);
  const requireWindows = (h: ResolvedHost): void => {
    if (h.os !== 'windows') throw new ControlError('CAPABILITY_UNAVAILABLE', `${h.name} is ${h.os}; these controls are Windows-only`, { host: h.name, os: h.os });
  };

  // Unit 3 of the consolidation campaign: the event-log query, the
  // Update/service controls, and the firewall/Defender controls converged
  // into one `win` tool — three members, sixteen actions. The four status_*
  // action names keep their disambiguated vocabulary (status_update /
  // status_service / status_firewall / status_defender): they are already
  // unique across the merged surface, and renaming them now would break
  // callers for no gain.
  //
  // timeoutMs discipline: the absorbed tools did NOT share one default — the
  // update member ran at 60000 while the service/firewall/defender/events
  // members ran at 30000, and the difference is real (silencing an async
  // install kick at 30s would report a failure it never was). So timeoutMs is
  // OPTIONAL at schema level on every member and each body resolves the
  // per-action default exactly as its absorbed tool did: update actions 60000,
  // everything else 30000. Pinned by the timeout-discipline tests.
  //
  // Confirm discipline unchanged: none of these tools ever had a confirm gate,
  // and this merge preserves that, it does not extend it — `install` stays
  // ungated (docs/AUDIT-STATE.md CONFIRM-1 records why). TRANSPORT_SEVERED_RISK
  // semantics are untouched: control-path services (sshd, ssh-agent,
  // termservice, terminalservices, winrm) are refused BEFORE anything runs on
  // start/stop/restart, and the read-back — not the exit code — decides
  // whether an action is confirmed.
  p.registerActionTool(
    'win',
    'Windows host controls over SSH PowerShell — firewall/Defender, Update/services, and event-log query in one action enum. Every mutation reads the affected setting back and reports the effective privilege, so a success is always measured and a token that cannot elevate is reported, not hidden. firewall actions: status_firewall (all profiles), set_profile (name + enabled, reads state back), add_allow_rule (inbound Allow for a port; reads the rule back), remove_rule (idempotent, verified). defender actions: status_defender (real-time / signature version / scan-overdue snapshot), realtime_set (on|off, reads the boolean back), signature_update (Update-MpSignature, reads the version back; scans are intentionally NOT started here — they run for minutes and would outlive a tool timeout). Mutations need an elevated session token; effective privilege and the measured read-back are always reported. update actions: status_update (pending count + top titles + usoclient availability via the Update COM API) and the asynchronous triggers scan|download|install via usoclient — these kick the Update session and return immediately (usoclient\'s own exit code is unreliable, so verify progress with status_update; the trigger result reports invocation, NOT verification). No automatic reboot. Reads work on any token; triggers need an elevated session token. service actions: status_service (all services, or one via service, optionally filtered by state; Name/DisplayName/Status/StartType, StartType joined from one Get-CimInstance Win32_Service pass). start/stop/restart ALWAYS read the service back and report the measured Status plus effective privilege — the read-back, not the exit code, decides whether the action is confirmed (restart reports the read-back status but claims NO match). Refuses stop/restart/start of services that carry the control path (sshd, ssh-agent, termservice, terminalservices, winrm) with TRANSPORT_SEVERED_RISK before running anything — a control-path service is refused per service, not per verb. events: a bounded historical event-log query — "the last N System errors, now" — distinct from the monitor tool events action, which only reports NEW events after a baseline. levels: Critical=1, Error=2, Warning=3, Info=4, Verbose=5. The payload returns as base64-of-UTF8 (event Messages carry arbitrary unicode); empty output means genuinely zero matching events, while an undecodable payload is reported as REMOTE_ERROR — never quietly as zero events.',
    [
      p.actionMember({
        actions: ['events'],
        fields: {
          host: z.string().optional(),
          logName: z.string().default('System'),
          levels: z.array(z.number().int().min(1).max(5)).default([1, 2, 3]),
          count: z.number().int().min(1).max(200).default(20),
          timeoutMs: z.number().int().min(100).max(120000).optional(),
        },
        run: async ({ host, logName, levels, count, timeoutMs }) => {
          const h = p.requireHost(host);
          requireWindows(h);
          const ms = timeoutMs ?? 30000;
          const res = await p.runChecked(h, 'win', eventQueryCommand(logName, levels, count), ms);
          if (res.code !== 0) return toolError('REMOTE_ERROR', `win events ${logName} on ${h.name} failed (exit ${res.code}): ${psErrorReason(res.stderr || res.stdout)}`, { host: h.name, logName, levels, count }, 'check the log name and that the session token may read the event log; retry, or run the raw Get-WinEvent via exec');
          const events = decodeWinEventJson(res.stdout);
          if (events === null) return toolError('REMOTE_ERROR', 'win events: could not decode the event payload', { host: h.name, logName, levels, count, stdoutPreview: res.stdout.trim().slice(0, 200) }, 'the command may have failed (check the log name/permissions); retry, or run the raw Get-WinEvent via exec');
          const n = events.length;
          const lines = events.slice(0, 5).map((e) => {
            const r = (e ?? {}) as Record<string, unknown>;
            return `${String(r.TimeCreated ?? '?')} ${String(r.Id ?? '?')} L${String(r.Level ?? '?')} ${String(r.ProviderName ?? '?')}`;
          });
          return toolText(
            `win events ${logName} L${levels.join(',')} on ${h.name}: ${n} event(s)${lines.length ? '\n' + lines.join('\n') : ''}${n === count ? '\nnote: returned exactly the count cap — possibly truncated by the count cap — raise count (max 200)' : ''}`,
            { host: h.name, logName, levels, count, returned: n, truncated: n >= count, events },
          );
        },
      }),
      p.actionMember({
        actions: ['status_firewall', 'set_profile', 'add_allow_rule', 'remove_rule', 'status_defender', 'realtime_set', 'signature_update'],
        requiresDescription: ['set_profile', 'add_allow_rule', 'remove_rule', 'realtime_set', 'signature_update'],
        fields: {
          host: z.string().optional(),
          name: z.enum(['Domain', 'Private', 'Public']).optional().describe('profile for set_profile'),
          enabled: z.boolean().optional().describe('target state for set_profile'),
          ruleName: z.string().min(1).max(200).optional().describe('rule DisplayName for add_allow_rule / remove_rule'),
          port: z.number().int().min(1).max(65535).optional(),
          protocol: z.enum(['tcp', 'udp']).optional(),
          on: z.boolean().optional().describe('real-time protection target for realtime_set'),
          timeoutMs: z.number().int().min(100).max(120000).optional(),
        },
        run: async ({ host, action, name, enabled, ruleName, port, protocol, on, timeoutMs }) => {
          const h = p.requireHost(host);
          requireWindows(h);
          const ms = timeoutMs ?? 30000;
          if (action === 'status_firewall') {
            const res = await p.runChecked(h, 'win', firewallStatusCommand(), ms);
            if (res.code !== 0) return toolError('REMOTE_ERROR', `firewall status failed: ${(res.stderr || res.stdout).trim().slice(0, 200)}`, { host: h.name });
            const profiles = extractJson(res.stdout);
            return toolText(`win status_firewall ${h.name}: ${JSON.stringify(profiles ?? res.stdout.trim())}`, { host: h.name, profiles });
          }
          // The seven security actions share one member; the firewall actions
          // are scoped here so a defender action can never fall into the
          // remove-rule dispatch below.
          const firewallAction = action === 'set_profile' || action === 'add_allow_rule' || action === 'remove_rule';
          if (!firewallAction && action !== 'status_defender' && action !== 'realtime_set' && action !== 'signature_update') {
            throw new ControlError('INTERNAL', `win: unexpected security action '${String(action)}'`, { action });
          }
          if (firewallAction) {
            if (action === 'set_profile' && (name === undefined || enabled === undefined)) {
              throw new ControlError('BAD_ARGS', 'set_profile needs name and enabled', { action });
            }
            if (action === 'add_allow_rule' && (!ruleName || port === undefined)) {
              throw new ControlError('BAD_ARGS', 'add_allow_rule needs ruleName and port (protocol defaults to tcp)', { action });
            }
            if (action === 'remove_rule' && !ruleName) throw new ControlError('BAD_ARGS', 'remove_rule needs ruleName', { action });
            const command =
              action === 'set_profile' ? firewallSetProfileCommand(name as string, enabled as boolean)
              : action === 'add_allow_rule' ? firewallAddRuleCommand(ruleName as string, port as number, protocol ?? 'tcp')
              : firewallRemoveRuleCommand(ruleName as string);
            const res = await p.runChecked(h, 'win', command, ms);
            const privilege = await winPriv(h);
            const readBack = res.stdout.trim().slice(0, 300);
            if (res.code !== 0) {
              return toolError('REMOTE_ERROR', `firewall ${action} failed: ${(res.stderr || res.stdout).trim().slice(0, 200)}`, { host: h.name, action, privilege }, isPrivileged(privilege) ? 'the token is elevated — check the arguments' : 'this mutation needs an elevated session token on the target; a standard-integrity token cannot change the firewall, and the read-back above shows the unchanged state');
            }
            if (action === 'remove_rule') {
              const rb = res.stdout.trim();
              // The builder emits REMOVED or STILL_PRESENT. A zero exit with the rule
              // still present is NOT a success — report it as failed, not success-shaped.
              const removed = /REMOVED/.test(rb) && !/STILL_PRESENT/.test(rb);
              if (!removed) {
                return toolError('REMOTE_ERROR', `firewall remove_rule "${ruleName}" on ${h.name}: the rule is still present after Remove-NetFirewallRule (read-back: ${rb.slice(0, 120) || 'empty'})`, { host: h.name, action, removed: false, privilege }, 'the rule may live under a different DisplayName than the one matched, or the token could not delete it (a non-elevated token cannot); inspect win status_firewall first');
              }
              return toolText(`win remove_rule "${ruleName}" on ${h.name} [privilege: ${privilege}]: removed (verified absent)`, { host: h.name, action, removed: true, privilege });
            }
            return toolText(`win ${action} on ${h.name} [privilege: ${privilege}]; read-back: ${readBack}`, { host: h.name, action, privilege, result: extractJson(res.stdout), readBack });
          }
          // ---- defender actions (same member; every firewall path above
          // returns, so nothing falls through) ----
          if (action === 'status_defender') {
            const res = await p.runChecked(h, 'win', defenderStatusCommand(), ms);
            if (res.code !== 0) return toolError('REMOTE_ERROR', `defender status failed: ${(res.stderr || res.stdout).trim().slice(0, 200)}`, { host: h.name });
            const status = extractJson(res.stdout);
            return toolText(`win status_defender ${h.name}: ${JSON.stringify(status ?? res.stdout.trim())}`, { host: h.name, status });
          }
          if (action === 'realtime_set' && on === undefined) {
            throw new ControlError('BAD_ARGS', 'realtime_set needs on:true|false — refusing to guess, because the wrong guess would disable real-time protection', { action });
          }
          const desired = action === 'realtime_set' ? (on as boolean) : undefined;
          const command = action === 'realtime_set' ? defenderRealtimeSetCommand(desired as boolean) : defenderSignatureUpdateCommand();
          const res = await p.runChecked(h, 'win', command, ms);
          const privilege = await winPriv(h);
          const readBack = res.stdout.trim().slice(0, 200);
          if (res.code !== 0) {
            return toolError('REMOTE_ERROR', `defender ${action} failed: ${(res.stderr || res.stdout).trim().slice(0, 200)}`, { host: h.name, action, privilege }, isPrivileged(privilege) ? 'the token is elevated — check the arguments' : 'this mutation needs an elevated session token on the target');
          }
          if (action === 'realtime_set') {
            // Only a literal true/false read-back proves the state. Coercing empty
            // or garbage to `false` would falsely "match" an on:false request and
            // report protection off when nothing was actually read.
            const raw = readBack.trim().toLowerCase();
            const actual = raw === 'true' ? true : raw === 'false' ? false : null;
            const matched = actual === null ? null : actual === desired;
            const outcome =
              matched === true ? ' (matched)' :
              matched === false ? ' (DID NOT MATCH)' :
              ' (read-back was not a boolean; the protection state is NOT verified)';
            return toolText(`win realtime_set ${desired} on ${h.name} [privilege: ${privilege}]; read-back RealTimeProtectionEnabled=${readBack || '<empty>'}${outcome}`, { host: h.name, action, desired, actual, matched, readBack, privilege });
          }
          return toolText(`win signature_update on ${h.name} [privilege: ${privilege}]; new AV signature: ${readBack}`, { host: h.name, action, signatureVersion: readBack, privilege });
        },
      }),
      p.actionMember({
        actions: ['status_update', 'scan', 'download', 'install', 'status_service', 'start', 'stop', 'restart'],
        requiresDescription: ['scan', 'download', 'install', 'start', 'stop', 'restart'],
        fields: {
          host: z.string().optional(),
          service: z.string().min(1).max(200).optional().describe('service name (required for start/stop/restart; optional -Name filter for status_service)'),
          state: z.enum(['running', 'stopped']).optional().describe('status filter on current Status'),
          timeoutMs: z.number().int().min(100).max(120000).optional(),
        },
        run: async ({ host, action, service, state, timeoutMs }) => {
          const h = p.requireHost(host);
          requireWindows(h);
          // Per-action default preserved from the absorbed tools: the update
          // actions ran at 60000, the service actions at 30000 — an explicit
          // timeoutMs always wins.
          const ms = timeoutMs ?? (action === 'status_update' || action === 'scan' || action === 'download' || action === 'install' ? 60000 : 30000);
          if (action === 'status_update') {
            const res = await p.runChecked(h, 'win', updateStatusCommand(), ms);
            const parsed = extractJson(res.stdout) as { PendingCount?: number; Top?: string[]; Usoclient?: boolean; error?: string } | null;
            if (parsed && parsed.error) return toolError('REMOTE_ERROR', `win status_update: ${parsed.error}`, { host: h.name, usoclient: parsed.Usoclient });
            if (!parsed) return toolError('REMOTE_ERROR', `win status_update returned no parseable result: ${res.stdout.trim().slice(0, 160)}`, { host: h.name });
            return toolText(`${h.name}: ${parsed.PendingCount ?? '?'} pending update(s); usoclient=${parsed.Usoclient}${parsed.Top?.length ? `\n` + parsed.Top.map((t) => `- ${t}`).join('\n') : ''}`, { host: h.name, pendingCount: parsed.PendingCount, usoclient: parsed.Usoclient, top: parsed.Top });
          }
          // An explicit condition (not a bare block) so the service section
          // below stays reachable for control-flow analysis.
          if (action === 'scan' || action === 'download' || action === 'install') {
            // Block scope: this section's res/privilege stay separate from the
            // service section's below (they were separate member functions
            // before the merge).
            const res = await p.runChecked(h, 'win', updateTriggerCommand(action), ms);
            const privilege = await winPriv(h);
            if (res.code !== 0) {
              return toolError('REMOTE_ERROR', `win ${action}: the command failed (exit ${res.code}): ${psErrorReason(res.stderr || res.stdout)}`, { host: h.name, action, privilege }, isPrivileged(privilege) ? 'the token is elevated — usoclient may still have failed to start the session; check win status_update' : 'this trigger needs an elevated session token on the target');
            }
            const m = /USO_EXIT=(-?\d+)/.exec(res.stdout);
            if (!m) {
              return toolError('REMOTE_ERROR', `win ${action}: usoclient produced no completion marker, so the trigger is unconfirmed.`, { host: h.name, action, privilege }, 'check win status_update (usoclient=true/false); if usoclient is present, retry, then verify progress with status_update');
            }
            const exitTok = m[1];
            // Honest framing: usoclient was invoked and returned, but the Update
            // session it starts is asynchronous and its progress is NOT observable
            // from here — so this reports invocation, not a verified trigger.
            return toolText(`win ${action}: usoclient invoked on ${h.name} (USO_EXIT=${exitTok}) [privilege: ${privilege}] — the trigger was NOT verified (usoclient is asynchronous); confirm with win status_update`, { host: h.name, action, usoclientExit: exitTok, privilege, invoked: true, verified: false, stdout: res.stdout.trim().slice(0, 200) });
          }
          // ---- service actions (same member; the update paths above always
          // return, so nothing falls through) ----
          if (action === 'status_service') {
            const res = await p.runChecked(h, 'win', serviceStatusCommand(service, state), ms);
            if (res.code !== 0) return toolError('REMOTE_ERROR', `win status_service failed: ${(res.stderr || res.stdout).trim().slice(0, 200)}`, { host: h.name, service, state }, 'Get-Service/Get-CimInstance may be blocked or the service filter wrong; retry with no service filter to see the full list');
            const parsed = extractJson(res.stdout);
            const services: Array<Record<string, unknown>> = parsed === null ? [] : Array.isArray(parsed) ? parsed as Array<Record<string, unknown>> : [parsed as Record<string, unknown>];
            const running = services.filter((s) => String(s.Status ?? '').toLowerCase() === 'running').length;
            const stopped = services.filter((s) => String(s.Status ?? '').toLowerCase() === 'stopped').length;
            const other = services.length - running - stopped;
            const summary = `win status_service on ${h.name}: ${services.length} service(s) — running=${running} stopped=${stopped}${other > 0 ? ' other=' + other : ''}`;
            const one = services.length === 1 ? services[0] : null;
            return toolText(
              one
                ? `${summary}\n${String(one.Name ?? '?')} "${String(one.DisplayName ?? '')}" — ${String(one.Status ?? '?')} (StartType=${String(one.StartType ?? 'unknown')})`
                : summary,
              { host: h.name, action: 'status_service', count: services.length, services },
            );
          }
          if (!service) throw new ControlError('BAD_ARGS', `${action} needs a service name`, { action });
          if (isSelfSeverService(service)) {
            throw new ControlError(
              'TRANSPORT_SEVERED_RISK',
              `win refuses to ${action} "${service}" on ${h.name} — it carries the ssh path`,
              { host: h.name, service },
              'stopping it drops your control path; use the console (or RDP) on the box, or run the raw Stop/Restart-Service through exec with override=sever-transport if you truly mean it',
            );
          }
          // status_service returned above, so action is one of the three change verbs here.
          const res = await p.runChecked(h, 'win', serviceChangeCommand(service, action as 'start' | 'stop' | 'restart'), ms);
          const privilege = await winPriv(h);
          const rb = extractJson(res.stdout);
          const rec = rb !== null && typeof rb === 'object' ? (Array.isArray(rb) ? (rb.length === 1 ? rb[0] : null) : rb) : null;
          const actual = rec && typeof (rec as Record<string, unknown>).Status === 'string' ? (rec as Record<string, unknown>).Status as string : null;
          if (res.code !== 0) {
            return toolError('REMOTE_ERROR', `win ${action} "${service}" on ${h.name} failed (exit ${res.code}): ${psErrorReason(res.stderr || res.stdout)}`, { host: h.name, action, service, privilege }, isPrivileged(privilege) ? 'the token is elevated — the service may have dependents (stop/restart refuses without -Force), may be disabled, or the name may not match; run win status_service first' : 'this mutation typically needs an elevated session token on the target; a standard-integrity token cannot start/stop most services');
          }
          if (action === 'restart') {
            return toolText(`win restart "${service}" on ${h.name} [privilege: ${privilege}]: command completed (exit 0); read-back Status=${actual ?? '<unparsed>'} — verify this is the state you want (no match is claimed for restart)`, { host: h.name, action, service, actual, privilege });
          }
          const desired = action === 'start' ? 'Running' : 'Stopped';
          const matched = actual !== null && actual.toLowerCase() === desired.toLowerCase();
          return toolText(`win ${action} "${service}" on ${h.name} [privilege: ${privilege}]: read-back Status=${actual ?? '<unparsed>'} ${matched ? '(confirmed)' : '(DID NOT MATCH — verify)'}`, { host: h.name, action, service, desired, actual, matched, privilege });
        },
      }),
    ],
  );

  // ---------------------------------------------------------------- shells --
  // Four tools become one (the per-verb shell tools — open/run/list/close —
  // collapse into a single `shell` action tool). Per-action field profiles
  // stay schema-exact — open takes only host, run takes id/command/timeoutMs/
  // override, list takes nothing, close takes id — so the merged tool is not
  // vaguer than what it absorbed. The lifecycle promises (resynced,
  // needsResync surfacing, the TIMEOUT "session is KEPT" contract,
  // refusal-before-remote-call ordering) are pinned by
  // test/shell-tools-characterization.test.ts.
  p.registerActionTool(
    'shell',
    'One managed shell tool. open — open a persistent interactive shell session on a host over SSH and return its session id; auth or network failures are reported honestly (AUTH_FAILED/HOST_UNREACHABLE). run — run one command inside an open session (it keeps cwd and env); commands run with stdin redirected from /dev/null — there is no interactive stdin (this also makes completion detection reliable for commands like nested ssh that would otherwise consume the tty). A timeout does NOT discard the session: the next run interrupts the stuck foreground job and resynchronises to a clean prompt, preserving cwd/env; only a shell that refuses to be interrupted (a SIGINT-ignoring hang) needs close then open. Unknown/dead session ids fail with SESSION_GONE, and the safety gate applies like exec. list — list open sessions (id, host, open/closed, and whether one needs resynchronisation after a timeout) so ids can be found and reused; an empty list honestly means none are open. close — close a session by id and free its channel; SESSION_GONE when the id is unknown or already closed.',
    [
      p.actionMember({
        actions: ['open'],
        fields: { host: z.string().optional() },
        requiresDescription: ['open'],
        run: async ({ host }) => {
          const h = p.requireHost(host);
          p.requireOs(h, 'shell open');
          const s = await ssh.openShell(h, h.address);
          return toolText(`shell session ${s.id} open on ${h.name}`, { id: s.id, host: s.host, address: s.address, user: s.user });
        },
      }),
      p.actionMember({
        actions: ['run'],
        fields: {
          id: z.string().min(1).describe("Session id from the shell tool's open action"),
          command: z.string().min(1),
          timeoutMs: z.number().int().min(100).max(120000).default(30000),
          override: z.enum(['sever-transport']).optional().describe('Set to "sever-transport" to run a command the safety gate refused'),
        },
        requiresDescription: ['run'],
        run: async ({ id, command, timeoutMs, override }) => {
          const sess = ssh.getSession(id);
          if (!sess) throw new ControlError('SESSION_GONE', `No such shell session: ${id} (list them with the shell tool's list action)`);
          const h = p.requireHost(sess.host);
          await p.safetyGate(h, 'shell', command, override);
          const res = await ssh.runInShell(id, command, timeoutMs);
          if (res.timedOut) {
            return toolError(
              'TIMEOUT',
              `shell run on ${id} did not complete before the timeout; this command's output/exit cannot be attributed. The session is KEPT — the next run interrupts the stuck command and resynchronises (cwd/env preserved).\nLast output:\n${res.output}`,
              { id, closed: res.closed, timedOut: true },
              'retry the run on the same id to recover it (it interrupts the leftover command first); if it keeps timing out the job ignores Ctrl-C or is still streaming — close the session and open a fresh one.',
            );
          }
          const note = res.resynced ? '[session resynchronised after a previous timeout; cwd/env preserved]\n' : '';
          return toolText(note + res.output, { id, closed: res.closed, output: res.output, resynced: res.resynced });
        },
      }),
      p.actionMember({
        actions: ['list'],
        fields: {},
        run: () => {
          const list = ssh.listSessions();
          return toolText(
            list.map((s) => `${s.id} ${s.host} ${s.closed ? 'closed' : 'open'}${s.needsResync ? ' [recoverable-after-timeout]' : ''} last-used=${new Date(s.lastUsedAt).toISOString()}`).join('\n') || 'no shell sessions are open',
            { sessions: list },
          );
        },
      }),
      p.actionMember({
        actions: ['close'],
        fields: { id: z.string().min(1) },
        requiresDescription: ['close'],
        run: async ({ id }) => {
          const closed = await ssh.closeShell(id);
          if (!closed) throw new ControlError('SESSION_GONE', `Shell session ${id} is not open (already closed or never existed)`);
          return toolText(`closed ${id}`, { id, closed: true });
        },
      }),
    ],
  );

  // ----------------------------------------------------------------- files --
  p.registerActionTool(
    'file_transfer',
    'Move one file between a host and this machine over SFTP, reporting measured byte counts; streams never decode, so arbitrary bytes survive. upload — an absolute local path to a remote path: auth/network failures surface as AUTH_FAILED/HOST_UNREACHABLE, an existing remote destination is refused unless overwrite:true, and a missing local source is caught locally (BAD_ARGS) before anything is sent, never re-reported as a remote failure. download — a remote path to an absolute local destination: a missing remote file fails as REMOTE_ERROR, and an existing local destination is refused unless overwrite:true. Both actions write files, so both require the call-intent description.',
    [
      p.actionMember({
        actions: ['upload'],
        fields: {
          host: z.string().optional(),
          remotePath: z.string().min(1).describe('Remote destination path'),
          localPath: z.string().min(1).describe('Absolute local file path'),
          overwrite: z.boolean().optional().describe('Replace the remote file if it already exists (default false)'),
        },
        requiresDescription: ['upload'],
        run: async ({ host, remotePath, localPath, overwrite }) => {
          const h = p.requireHost(host);
          requireAbsolute(localPath, 'localPath');
          // Fail fast on a bad local path: otherwise a typo reaches SFTP and comes
          // back as REMOTE_ERROR, which mispoints the caller at the remote host.
          if (!existsSync(localPath)) {
            throw new ControlError('BAD_ARGS', `Local source does not exist: ${localPath}. Nothing was uploaded. Check the path (must be an absolute path to an existing local file).`, { localPath }, 'confirm localPath exists on this machine (the host running control-mcp), not on the target; list it to correct the name');
          }
          if (overwrite !== true) {
            await refuseExistingRemote(p, h, remotePath);
          }
          const res = await ssh.uploadFile(h, h.address, localPath, remotePath);
          return toolText(`uploaded ${res.bytes} bytes from ${localPath} to ${remotePath} on ${h.name}`, { host: h.name, remotePath, localPath, bytes: res.bytes });
        },
      }),
      p.actionMember({
        actions: ['download'],
        fields: {
          host: z.string().optional(),
          remotePath: z.string().min(1).describe('Remote source path'),
          localPath: z.string().min(1).describe('Absolute local destination path'),
          overwrite: z.boolean().optional().describe('Replace the local file if it already exists (default false)'),
        },
        requiresDescription: ['download'],
        run: async ({ host, remotePath, localPath, overwrite }) => {
          const h = p.requireHost(host);
          requireAbsolute(localPath, 'localPath');
          if (overwrite !== true && existsSync(localPath)) {
            throw new ControlError('BAD_ARGS', `Local destination already exists: ${localPath}. Pass overwrite:true to replace it.`, { localPath });
          }
          const res = await ssh.downloadFile(h, h.address, remotePath, localPath);
          return toolText(`downloaded ${res.bytes} bytes from ${remotePath} to ${localPath}`, { host: h.name, remotePath, localPath, bytes: res.bytes });
        },
      }),
    ],
  );

  p.registerActionTool(
    'file_find',
    'Find and inspect files on a host. Every action takes its root as `path`: list requires it; glob defaults to / on Linux and C:\\ on Windows; search defaults to . (the SSH login cwd). list — a remote directory over SFTP (name, size, type from the mode bits, mode, mtime), capped to 500 entries per call with the total reported; missing directories fail with REMOTE_ERROR. glob — files by NAME under a directory over SSH, newest-first, bounded by maxResults; the glob dialect differs by OS and is not interchangeable (GNU find -path on Linux, where ** behaves like * because -path spans "/", versus PowerShell -like (* ? [ ]) on Windows, which compares case-insensitively by default, so *.LOG also matches file.log); a capped answer says so and whether more matches may exist. search — CONTENT matches as path:line:text over SSH (the pattern field is `regex`); the regex dialect is POSIX ERE (grep -E) on Linux and .NET (Select-String) on Windows; grep\'s exit 1 means "no matches" and is reported as success-with-no-results, never as a failure; binary files are skipped and output is capped by maxResults.',
    [
      p.actionMember({
        actions: ['list'],
        fields: {
          host: z.string().optional(),
          path: z.string().min(1).describe('Remote directory to list (required; the payload reports it under remotePath)'),
        },
        run: async ({ host, path }) => {
          const h = p.requireHost(host);
          const entries = await ssh.listDir(h, h.address, path);
          // Cap the returned list: a directory like C:\Windows\System32 has thousands
          // of entries and would otherwise dump megabytes into the model's context.
          const cap = 500;
          const shown = entries.slice(0, cap);
          const truncated = entries.length > cap;
          const lines = shown.map((e) => `${e.type ?? '?'} ${e.name}${e.size !== undefined ? ` ${e.size}B` : ''}`).join('\n');
          return toolText(
            `${entries.length} entries in ${path} on ${h.name}${truncated ? ` (showing first ${cap}; more available — narrow the path)` : ''}\n${lines}`,
            { host: h.name, remotePath: path, total: entries.length, shown: shown.length, truncated, entries: shown },
          );
        },
      }),

  // ------------------------------------------------------- file management --
  // The read/write family `exec` can only do clumsily, over the same audited
  // route. Cross-OS by design: Linux uses GNU find (its own glob, via -path) and
  // grep -E, Windows uses PowerShell (-like, Select-String with a .NET regex).
  // The dialects genuinely differ, so each description says which one applies
  // instead of pretending they are interchangeable. Every result is bounded and
  // every bound it hits is reported.

      p.actionMember({
        actions: ['glob'],
        fields: {
          host: z.string().optional(),
          pattern: z.string().min(1).describe('Glob relative to path, e.g. "*.log" or "src/**/*.ts"'),
          path: z.string().optional().describe('Directory to search under (default "/" on linux, "C:\\" on windows)'),
          maxResults: z.number().int().min(1).max(2000).default(200),
          timeoutMs: z.number().int().min(100).max(120000).default(30000),
        },
        run: async ({ host, pattern, path, maxResults, timeoutMs }) => {
          const h = p.requireHost(host);
          const gOs = p.requireOs(h, 'file_find');
          const root = path ?? (gOs === 'windows' ? 'C:\\' : '/');
          const res = await p.runChecked(h, 'file_find', buildGlobCommand(gOs, { root, pattern, filesOnly: true, maxResults }), timeoutMs);
          if (res.code !== 0) {
            // Honesty about what can be diagnosed: the query ends in 2>/dev/null (it
            // suppresses the permission-denied noise of a recursive walk), so on Linux
            // find's own message — including "command not found" — never reaches us and
            // the exit code is the only evidence. Windows PowerShell writes to stderr,
            // which is NOT redirected, so its text is usable there.
            const out = `${res.stderr}\n${res.stdout}`;
            const missing = /is not recognized|not recognized|: not found|command not found/i.test(out);
            const gone = h.os === 'linux' && res.code === 127;
            const why = missing || gone
              ? ` — no find(1)/powershell on the target${gone ? ' (exit 127)' : ''}`
              : '';
            return toolError(
              'REMOTE_ERROR',
              `file_find glob ${pattern} under ${root} on ${h.name}: ${exitLabel(res)}${why}`,
              { host: h.name, root, pattern, exitCode: res.code, signal: res.signal, timedOut: res.timedOut, stdout: res.stdout, stderr: res.stderr },
              missing || gone
                ? 'install the search tool the target lacks (GNU findutils on Linux, PowerShell on Windows), or run an equivalent command via exec'
                : h.os === 'linux'
                  ? 'the query suppresses find\'s stderr (2>/dev/null), so re-run the equivalent find via exec without it to read the reason; confirm the root with file_find list, and raise timeoutMs for a very large tree'
                  : 'check the root exists with file_find list and raise timeoutMs for a very large tree',
            );
          }
          // Parse everything the target sent, then bound the result here so the count
          // reported is the count actually seen.
          const all = (h.os === 'windows' ? parseWinGlobOutput : parseFindOutput)(res.stdout, Number.MAX_SAFE_INTEGER);
          const shown = all.slice(0, maxResults);
          // Windows caps remotely (Select-Object -First), so filling the cap means
          // more matches exist that were never sent; on Linux the count is exact
          // unless the transport's 2 MiB output ceiling truncated it.
          const capped = h.os === 'windows' ? shown.length >= maxResults : all.length > maxResults;
          const capNote = !capped ? ''
            : h.os === 'windows' ? ` (capped at ${maxResults} by the remote query — more matches may exist; narrow the pattern or raise maxResults)`
            : ` (${all.length} matched, showing the newest ${shown.length}; narrow the pattern or raise maxResults)`;
          return toolText(
            `${shown.length} file(s) matching ${pattern} under ${root} on ${h.name}${capNote}${res.truncated ? ' [remote output was truncated at 2 MiB; this list is incomplete]' : ''}` +
              (shown.length ? '\n' + shown.map((f) => `${new Date(f.mtimeMs).toISOString()} ${f.path}`).join('\n') : ''),
            { host: h.name, root, pattern, matches: shown.length, totalSeen: all.length, capped, truncatedOutput: res.truncated, files: shown },
          );
        },
      }),

      p.actionMember({
        actions: ['search'],
        fields: {
          host: z.string().optional(),
          regex: z.string().min(1).describe('Regex: ERE on Linux (grep -E), .NET on Windows (Select-String)'),
          path: z.string().optional().describe('Directory to search (default "." = the SSH login cwd; a relative path is fine)'),
          include: z.string().optional().describe('Restrict file names, e.g. "*.ts" (grep --include on Linux, -like on Windows)'),
          maxResults: z.number().int().min(1).max(2000).default(200),
          timeoutMs: z.number().int().min(100).max(120000).default(30000),
        },
        run: async ({ host, regex, path, include, maxResults, timeoutMs }) => {
          const h = p.requireHost(host);
          const sOs = p.requireOs(h, 'file_find');
          const root = path ?? '.';
          const res = await p.runChecked(h, 'file_find', buildSearchCommand(sOs, { root, pattern: regex, include, maxResults }), timeoutMs);
          // grep exits 1 for "no matches": that is success with zero results. >=2 is a
          // real remote failure, and a missing exit status (timeout, or no exit-status
          // payload) is never reported as success.
          // Windows caveat (cycle-2 F-T12-1 follow-up, measured): ps-sshd wraps every
          // command in its own powershell -EncodedCommand, and a nested powershell
          // exiting non-zero makes the OUTER wrapper exit 1 regardless of the inner
          // code (measured: inner 2 -> outer 1). So a guarded failure from the emitted
          // script — invalid regex, missing root; both Write-Error + exit 2 — arrives
          // as exit 1 with the cause on stderr. Detect those by their stderr markers
          // instead of trusting the exit code; a true "no matches" never writes them.
          const guardedWindowsFailure =
            h.os === 'windows' && res.code !== null && res.code !== 0 &&
            /invalid regex pattern|root is missing or unreadable/.test(res.stderr);
          if (res.code === null || res.code >= 2 || guardedWindowsFailure) {
            // 127 is measurable evidence of a missing search tool even when the shell
            // says nothing usable; the text forms are the Windows/cmd spellings.
            const missing = /command not found|: not found|is not recognized|not recognized/i.test(`${res.stderr}\n${res.stdout}`);
            const gone = h.os === 'linux' && res.code === 127;
            const need = h.os === 'windows' ? 'powershell' : 'grep';
            return toolError(
              'REMOTE_ERROR',
              `file_find search in ${root} on ${h.name}: ${exitLabel(res)}${missing || gone ? ` — no ${need} on the target${gone ? ' (exit 127)' : ''}` : ''}`,
              { host: h.name, root, pattern: regex, include, exitCode: res.code, signal: res.signal, timedOut: res.timedOut, stdout: res.stdout, stderr: res.stderr },
              missing || gone
                ? `install ${need} on the target, or run an equivalent search via exec`
                : 'check the root exists with file_find list; a bad regex can also fail this way (ERE on Linux, .NET on Windows)',
            );
          }
          const all = (h.os === 'windows' ? parseWinSearchOutput : parseGrepOutput)(res.stdout, Number.MAX_SAFE_INTEGER);
          const shown = all.slice(0, maxResults);
          const capped = h.os === 'windows' ? shown.length >= maxResults : all.length > maxResults;
          const capNote = !capped ? ''
            : h.os === 'windows' ? ` (capped at ${maxResults} by the remote query — more matches may exist; narrow the pattern or raise maxResults)`
            : ` (${all.length} matched, showing the first ${shown.length}; raise maxResults for the rest)`;
          // A non-zero exit here is meaningful, not noise: on Linux it is grep's
          // "no matches" code; on Windows the script only fails if PowerShell did.
          const exitNote = res.code === 0 ? ''
            : h.os === 'linux' ? ' [grep exit 1 = no matches]'
            : ` [powershell exit ${res.code}: ${(res.stderr || res.stdout).trim().slice(0, 160) || 'no output'}]`;
          return toolText(
            `${shown.length} match(es) for ${regex} under ${root} on ${h.name}${capNote}${exitNote}${res.truncated ? ' [remote output was truncated at 2 MiB; this list is incomplete]' : ''}` +
              (shown.length ? '\n' + shown.map((m) => `${m.path}:${m.line}:${m.text}`).join('\n') : ''),
            { host: h.name, root, pattern: regex, include: include ?? null, matches: shown.length, totalSeen: all.length, capped, truncatedOutput: res.truncated, exitCode: res.code, results: shown },
          );
        },
      }),

    ],
  );

  p.define(
    'file_read',
    'Read a bounded window of a remote text file over SFTP (no shell involved) and return numbered lines under a header stating the window, the real line count, and the file\'s line endings. A file larger than maxBytes is read truncated at a codepoint boundary and says so; a file with a NUL byte in the first 8 KiB, or that is not valid UTF-8, is refused in favour of file_transfer download rather than shown as replacement characters.',
    {
      host: z.string().optional(),
      remotePath: z.string().min(1),
      offset: z.number().int().min(1).default(1).describe('1-based first line to return'),
      limit: z.number().int().min(1).max(20000).default(2000).describe('Maximum lines to return'),
      maxBytes: z.number().int().min(1).max(8388608).default(1048576).describe('Stream ceiling; a larger file is read truncated'),
    },
    async ({ host, remotePath, offset, limit, maxBytes }) => {
      const h = p.requireHost(host);
      const r = await ssh.readRemoteFile(h, h.address, remotePath, { maxBytes });
      if (looksBinary(r.buffer)) {
        return toolError(
          'BAD_ARGS',
          'file looks binary; use file_transfer download',
          { host: h.name, remotePath, bytesRead: r.buffer.length },
          'file_transfer download copies it verbatim — decoding it as text here would return mojibake, so nothing is shown',
        );
      }
      // Validity gate, kept SEPARATE from the NUL gate above: a NUL byte is
      // valid UTF-8 (binary), invalid bytes are not (refuse, don't show
      // U+FFFD as content). Decoding lost bytes as text and writing them back
      // would permanently corrupt the file, so reading them at all is unsafe.
      let text: string;
      try {
        text = decodeUtf8Strict(r.buffer);
      } catch {
        return toolError(
          'BAD_ARGS',
          'file is not valid UTF-8 — refusing to show it, because undecodable bytes would appear as replacement characters',
          { host: h.name, remotePath, bytesRead: r.buffer.length },
          'use file_transfer download, which copies bytes verbatim; nothing here was shown or changed',
        );
      }
      const bom = hasUtf8Bom(r.buffer);
      const lineEnding = detectLineEnding(text);
      const w = sliceLines(text, offset, limit);
      const notes: string[] = [`[line endings: ${lineEnding}${bom ? ', UTF-8 BOM stripped from display' : ''}]`];
      if (r.truncated) notes.push(`(file larger than maxBytes ${maxBytes}B — read truncated at a codepoint boundary after ${r.buffer.length} bytes; use file_transfer download or raise maxBytes)`);
      if (w.shown.length === 0) notes.push(`(offset ${offset} is past the end of the file — ${w.totalLinesSeen} line(s) seen)`);
      const header = `${remotePath} lines ${w.firstLine}-${w.lastLine} of ${w.totalLinesSeen} ${notes.join(' ')}`;
      return toolText(
        `${header}${w.shown.length ? '\n' + w.shown.map((line, i) => `${w.firstLine + i}: ${line}`).join('\n') : ''}${w.truncatedByLimit ? `\n… use offset=${w.lastLine + 1} to continue` : ''}`,
        { host: h.name, remotePath, offset, firstLine: w.firstLine, lastLine: w.lastLine, totalLinesSeen: w.totalLinesSeen, truncatedByBytes: r.truncated, truncatedByLimit: w.truncatedByLimit, bytesRead: r.buffer.length, lineEnding, bom, lines: w.shown },
      );
    },
  );

  p.define(
    'file_write',
    'Write (or append) text to a remote file over SFTP as UTF-8 and report the byte count. Without append, an existing destination is refused unless overwrite:true and a directory target is refused — the same guard as file_transfer upload. For targeted edits use file_patch. This is a blind overwrite (no match check): text copied back from sanitized tool output can write escape sequences literally, so for byte-exact round-trips use file_transfer download/upload instead.',
    {
      description: z.string().min(1).max(200).describe(INTENT_DESCRIPTION),
      host: z.string().optional(),
      remotePath: z.string().min(1),
      content: z.string().default('').describe('Text to write as UTF-8; an empty string truncates the file (or appends nothing)'),
      append: z.boolean().default(false).describe('Append instead of replacing the file'),
      overwrite: z.boolean().default(false).describe('Replace an existing file when not appending (default false)'),
    },
    async ({ host, remotePath, content, append, overwrite }) => {
      const h = p.requireHost(host);
      let mode: 'created' | 'replaced' | 'appended' = append ? 'appended' : 'created';
      // Fail-closed: the destination's state could not be established, so we
      // refuse to write — and say plainly that nothing was written. Note that
      // statRemote resolving null means "no such file" (fine for both modes);
      // only a genuine failure throws here.
      let st: { size: number; mtime: number; isDirectory: boolean } | null;
      try {
        st = await ssh.statRemote(h, h.address, remotePath);
      } catch (err) {
        if (err instanceof ControlError) {
          throw new ControlError(
            err.code,
            `could not stat the destination, so nothing was written: ${err.message}`,
            { remotePath, host: h.name, ...err.detail },
            err.hint,
          );
        }
        throw new ControlError(
          'INTERNAL',
          `could not stat the destination, so nothing was written: ${err instanceof Error ? err.message : String(err)}`,
          { remotePath, host: h.name },
          'check the host connection and the path, then retry; no bytes were transferred',
        );
      }
      if (!append) {
        if (st?.isDirectory) {
          throw new ControlError('BAD_ARGS', `target is a directory: ${remotePath} on ${h.name}`, { remotePath, host: h.name }, 'file_write writes files — pass a file path (file_find list shows each entry type)');
        }
        if (st && overwrite !== true) {
          throw new ControlError('BAD_ARGS', `Remote destination already exists: ${remotePath} on ${h.name}. Pass overwrite:true to replace it.`, { remotePath, host: h.name, size: st.size, mtime: new Date(st.mtime).toISOString() });
        }
        if (st) mode = 'replaced';
      }
      // Line-ending disclosure: sample the existing target's head (bounded) so
      // the report can say whether this write changes the file's style or
      // mixes endings. A sampling failure is reported, never guessed at.
      let priorLineEnding: LineEnding | null = null;
      let priorSampleFailed = false;
      if (st && !st.isDirectory && st.size > 0) {
        try {
          const prior = await ssh.readRemoteFile(h, h.address, remotePath, { maxBytes: 65536 });
          priorLineEnding = detectLineEndingBytes(prior.buffer);
        } catch {
          priorSampleFailed = true;
        }
      }
      const written = detectLineEnding(content);
      const w = await ssh.writeRemoteFile(h, h.address, remotePath, Buffer.from(content, 'utf8'), { append });
      const note =
        priorLineEnding !== null && priorLineEnding !== written
          ? ` — line-ending style changes: file was ${priorLineEnding}, written content is ${written}${written === 'mixed' ? ' (mixes endings within itself)' : ''}`
          : '';
      const structured: Record<string, unknown> = {
        host: h.name,
        remotePath,
        bytes: w.bytes,
        mode,
        lineEndingWritten: written,
        lineEndingPrior: priorLineEnding,
      };
      if (priorSampleFailed) {
        structured.lineEndingPriorNote = 'existing file could not be sampled (read failed or file vanished); style change not assessed';
      }
      return toolText(`wrote ${w.bytes} bytes (${mode}) to ${remotePath} on ${h.name}${note}`, structured);
    },
  );

  // A truncated read must never be written back — it would silently truncate the
  // remote file — so the patch path reads at the family ceiling and refuses above it.
  const PATCH_MAX_BYTES = 8 * 1024 * 1024;

  p.define(
    'file_patch',
    'Apply targeted string edits to a remote text file (read -> patch -> write over SFTP). Each edit\'s oldString must match exactly once unless replaceAll:true; a 0-match or ambiguous match refuses the WHOLE patch, so no edit lands on its own. Binary files, files that are not valid UTF-8, and files over 8 MiB are refused rather than rewritten — patching decodes and re-encodes, so undecodable bytes would be permanently replaced.',
    {
      description: z.string().min(1).max(200).describe(INTENT_DESCRIPTION),
      host: z.string().optional(),
      remotePath: z.string().min(1),
      edits: z
        .array(z.object({ oldString: z.string(), newString: z.string(), replaceAll: z.boolean().optional() }).strict())
        .min(1)
        .describe('Applied in order against the working text: each edit sees the previous edit\'s result'),
    },
    async ({ host, remotePath, edits }) => {
      const h = p.requireHost(host);
      const r = await ssh.readRemoteFile(h, h.address, remotePath, { maxBytes: PATCH_MAX_BYTES });
      if (looksBinary(r.buffer)) {
        return toolError('BAD_ARGS', 'file looks binary; use file_transfer download, edit locally, then file_transfer upload', { host: h.name, remotePath, bytesRead: r.buffer.length }, 'a string patch on bytes decoded as text can corrupt the file, so nothing was written');
      }
      if (r.truncated) {
        return toolError(
          'BAD_ARGS',
          `file is larger than the ${PATCH_MAX_BYTES}B read ceiling, so this read is truncated — writing it back would truncate the remote file`,
          { host: h.name, remotePath, bytesRead: r.buffer.length },
          'use file_transfer download + upload for a file this large, or run a stream editor on the target via exec',
        );
      }
      // Validity gate: patching is read → decode → edit → re-encode → write.
      // Decoding undecodable bytes substitutes U+FFFD, and the re-encode
      // permanently rewrites every such byte (measured: cp1252 `caf\xe9?`
      // patched `caf`→`CAF` came back with `ef bf bd` where `\xe9` was).
      // Refuse and write NOTHING.
      let text: string;
      try {
        text = decodeUtf8Strict(r.buffer);
      } catch {
        return toolError(
          'BAD_ARGS',
          'file is not valid UTF-8 — refusing to patch: writing back would replace undecodable bytes',
          { host: h.name, remotePath, bytesRead: r.buffer.length },
          'use file_transfer download, edit the bytes locally with a tool that preserves them, then file_transfer upload; file_patch only works on valid UTF-8 text',
        );
      }
      const hadBom = hasUtf8Bom(r.buffer);
      const before = detectLineEnding(text);
      // applyPatch validates every edit against a working copy first, so a bad
      // edit anywhere means nothing is written.
      let newText: string;
      let results: PatchResult[];
      try {
        const patched = applyPatch(text, edits);
        newText = patched.newText;
        results = patched.results;
      } catch (err) {
        // file_find read shows lines without the \r, so an LF-built oldString cannot
        // match CRLF content. When that is the likely cause, say so instead of
        // the generic "match exactly" hint.
        if (err instanceof ControlError && /patch oldString not found/.test(err.message) && text.includes('\r\n')) {
          const normalized = text.replace(/\r\n/g, '\n');
          if (edits.some((e) => !text.includes(e.oldString) && normalized.includes(e.oldString))) {
            throw new ControlError(
              'BAD_ARGS',
              `${err.message} — the file uses CRLF line endings`,
              err.detail,
              "file_find read shows lines without the \\r, so an LF-only oldString cannot match: include the file's CRLF endings in oldString, or match within a single line",
            );
          }
        }
        throw err;
      }
      const after = detectLineEnding(newText);
      // TextDecoder strips a leading BOM; put it back so the bytes round-trip
      // (unless an edit itself introduced one at the start).
      const outBuf =
        hadBom && !newText.startsWith('\uFEFF')
          ? Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(newText, 'utf8')])
          : Buffer.from(newText, 'utf8');
      await ssh.writeRemoteFile(h, h.address, remotePath, outBuf, { append: false });
      const endingNote = after !== before ? ` — line endings changed: ${before} → ${after}` : '';
      return toolText(
        `patched ${remotePath}: ${results.map((x) => `edit#${x.index} replaced ${x.replaced}`).join('; ')} — read-modify-write, not atomic: concurrent edits can be lost${endingNote}`,
        { host: h.name, remotePath, results, bytesWritten: outBuf.length, lineEndingBefore: before, lineEndingAfter: after, bomPreserved: hadBom },
      );
    },
  );

  // ------------------------------------------------------- local networking --
  // Three former tools converged here: the reachability prober (Cycle-4 UNIT B
  // had merged the old ICMP and TCP-port tools into it) and the local-
  // discovery tool (this machine's ARP cache + the raw-socket CDP listener).
  // `mode` stays a member-level field of probe — ping/tcp are probe dialects,
  // NOT top-level actions. Per-member defaults preserved, not unified: probe
  // timeoutMs 2000 (100..15000), cdp timeoutMs 15000 (1000..50000); arp and
  // the ping path carry no timeout knob of their own.
  // Honesty pinned: probe's timeout/error strings explain refusals instead of
  // silently reporting "down"; empty ARP = "the arp command yielded nothing
  // parseable"; empty CDP = "no neighbors were observed"; a CDP listener that
  // cannot run reports CAPABILITY_UNAVAILABLE as a LOCAL condition of the
  // control machine, never a verdict about a target. Each probe mode keeps its
  // former payload verbatim — ping: {address, reachable, timeoutMs}; tcp:
  // {address, port, open, error} — plus `mode` so callers can tell the modes
  // apart; `port` is required for tcp and refused as BAD_ARGS named after the
  // tcp action. Contract pinned by test/netprobe.test.ts and
  // test/net-tools-characterization.test.ts.
  p.registerActionTool(
    'net',
    'Local network operations — reachability probing plus discovery on the control machine itself. probe: probe local network reachability, no host config needed: mode "ping" (default) pings an address and reports whether it answers; mode "tcp" opens a TCP socket to address:port and reports whether something listens there (22 = ssh, 3389 = rdp). Timeout/error strings explain refusals; port is required for mode "tcp". arp: read this machine ARP route cache (address to MAC) so MACs and addresses can be cross-checked; an empty table honestly means the arp command yielded nothing parseable. cdp: listen with a raw-socket CDP listener on a network interface (Get-NetAdapter InterfaceIndex) for Windows CDP neighbor frames up to timeoutMs; an empty result honestly means no neighbors were observed, and a listener that cannot run fails with CAPABILITY_UNAVAILABLE — a local condition of the control machine (raw sockets typically need an elevated control-mcp process), never a verdict about the target.',
    [
      p.actionMember({
        actions: ['probe'],
        fields: {
          mode: z.enum(['ping', 'tcp']).default('ping'),
          address: z.string().min(1),
          port: z.number().int().min(1).max(65535).optional(),
          timeoutMs: z.number().int().min(100).max(15000).default(2000),
        },
        run: async ({ mode, address, port, timeoutMs }) => {
          // F6: a leading dash would let the address be parsed as a flag by the
          // probe/ping command line. Refuse before anything spawns.
          if (address.startsWith('-')) {
            throw new ControlError(
              'BAD_ARGS',
              `address must not start with "-": ${address}`,
              { address },
              'pass a bare IP or hostname (e.g. 192.0.2.10); a leading dash can be parsed as a command-line flag',
            );
          }
          if (mode === 'tcp') {
            if (port === undefined) {
              throw new ControlError(
                'BAD_ARGS',
                'net (action "probe") mode "tcp" requires port (the TCP probe target port)',
                { mode: 'tcp' },
                'pass port=<1-65535> together with mode="tcp", or use mode="ping", which needs no port',
              );
            }
            const r = await probeTcp(address, port, timeoutMs);
            return toolText(`tcp ${address}:${port}: ${r.open ? 'open' : 'closed'}${r.error ? ' (' + r.error + ')' : ''}`, { mode, address, port, open: r.open, error: r.error });
          }
          const reachable = await ping(address, timeoutMs);
          return toolText(`ping ${address}: ${reachable ? 'reachable' : `no reply within ${timeoutMs}ms`}`, { mode, address, reachable, timeoutMs });
        },
      }),
      p.actionMember({
        actions: ['arp'],
        fields: {},
        run: async () => {
          const entries = await localArpTable();
          return toolText(
            entries.map((e) => `${e.address} ${e.mac ?? '(no mac)'}${e.iface ? ' on ' + e.iface : ''}`).join('\n') || 'arp table is empty',
            { entries },
          );
        },
      }),
      p.actionMember({
        actions: ['cdp'],
        fields: {
          interfaceIndex: z.number().int().min(0).max(32),
          timeoutMs: z.number().int().min(1000).max(50000).default(15000),
        },
        run: async ({ interfaceIndex, timeoutMs }) => {
          const neighbors = await p.listenCdpGuarded(interfaceIndex, timeoutMs);
          if (neighbors === null) {
            return toolError('CAPABILITY_UNAVAILABLE', 'the raw-socket CDP listener (powershell) could not start or exited abnormally on the control machine (this is a local failure, not a target failure); raw sockets typically need an elevated control-mcp process.', { interfaceIndex, timeoutMs }, 'run control-mcp elevated, or skip CDP discovery if raw-socket capture is not available here');
          }
          return toolText(`cdp interface ${interfaceIndex}: ${neighbors.length} neighbor(s)`, { interfaceIndex, timeoutMs, neighbors });
        },
      }),
    ],
  );

  // The old tracked-cycle tool and the old fire-and-forget power tool merged
  // into one `power` tool (lead ruling): one
  // action enum — shutdown/reboot are the fire-and-forget path, cycle is the
  // tracked superset. confirm:"yes" is uniform across all three, and every
  // refusal carries an action-specific hint (the old fire-and-forget refusal
  // fell back to the generic BAD_ARGS table entry — fixed here as its own
  // correction, not a by-product of the merge). timeoutMs stays per-member:
  // the untracked member keeps 15000/30000, the cycle member keeps its
  // internal 30000 — deliberately not unified (each member keeps the timeout
  // its own state machine needs; see also the win tool's per-action timeout
  // pattern).
  //
  // Second fold (campaign unit 1): the old wake-packet tool and the old
  // cycle-status reader joined this tool as actions wake and status. confirm:"yes" stays exactly where it was —
  // required on shutdown/reboot/cycle, NOT on wake (a magic packet is not
  // destructive) and not on status (a read). The wake honesty payload (send-is-
  // not-evidence, watching / awake +Ns / timeout, per-interface fan-out,
  // malformed-MAC BAD_ARGS, duplicate-watch refusal) and the status 'silence is
  // reported as silence, never off' wording moved verbatim into the members and
  // the description.
  const powerRefusal = (action: 'shutdown' | 'reboot' | 'cycle', host?: string) =>
    toolError(
      'BAD_ARGS',
      `power refuses without confirm:"yes" — ${
        action === 'cycle'
          ? 'a cycle powers a machine off and back on'
          : action === 'reboot'
            ? 'a reboot is a one-way transport event'
            : 'a shutdown is only undone by rebooting on site or a wake packet'
      }, so it must be requested intentionally.`,
      { action, host: host ?? null },
      `re-issue with confirm:"yes"${action === 'cycle' ? '; read the result with power (action "status")' : ''}`,
    );

  p.registerActionTool(
    'power',
    'Power a LAN host — one action enum for every loud operation. shutdown/reboot are fire-and-forget: issue the stop command (windows: shutdown /s /t 5 or /r /t 5, linux: systemctl poweroff or reboot) and report the exit; the box stays off until reached on site or woken (shutdown), or comes back up (reboot). cycle is a TRACKED power cycle: issue the stop, watch the address go silent, send one magic packet for a shutdown (a reboot sends none - the host is expected to answer on its own), watch it answer again, and keep a timestamped timeline; read it with the status action, never re-issue it to check progress. shutdown/reboot/cycle are destructive and require confirm:"yes"; wake and status do not. wake sends the Wake-on-LAN magic packet for a MAC address over the LAN and reports per-target socket-send results — a successful send is NOT evidence the frame reached the NIC, and not evidence the machine woke; pass address (the IP you expect it to answer on) and the server keeps a wake-watch on it: the call returns immediately with a watch id, status reports watching / awake (+Ns) / timeout, and a second wake for the same MAC while that watch runs sends NOTHING (it returns the running snapshot instead); without an explicit broadcast target it fans out to every IPv4 interface\'s directed broadcast plus 255.255.255.255; malformed MACs fail with BAD_ARGS. status reads tracked power cycles and wake-watches: phase, the measured timeline (when the address went silent, when the magic packet went out, when it answered again), probe counts, and the verdict. Poll-based, never push — this is how you check a cycle instead of re-issuing it. Silence is reported as silence, never as "off"; empty output honestly means nothing is being tracked by this server process. shutdown/reboot/cycle refuse any host whose address is localhost/loopback or matches the machine running control-mcp. Remotely observable silence is NOT power state, so the tracked timeline says silent / answered and never off / on: silence is equally consistent with powered off, asleep, wedged mid-shutdown, or off-network.',
    [
      p.actionMember({
        actions: ['shutdown', 'reboot'],
        fields: {
          host: z.string().optional(),
          confirm: z.enum(['yes']).optional().describe('Must be exactly "yes" or the tool refuses'),
          timeoutMs: z.number().int().min(100).max(30000).default(15000),
        },
        run: async ({ action, host, confirm, timeoutMs }) => {
          if (confirm !== 'yes') return powerRefusal(action === 'reboot' ? 'reboot' : 'shutdown', host);
          const h = p.requireHost(host);
          p.requireOs(h, 'power');
          // Boundary self-check (phantom-cycle fix family): refuse a self-target
          // before anything is issued. power() keeps the same guard as
          // belt-and-braces for every other caller.
          const refusal = selfTargetRefusal(h);
          if (refusal !== null) throw refusal;
          const pw = await p.power(h, action as 'reboot' | 'shutdown', timeoutMs);
          const tail =
            action === 'reboot'
              ? 'the box will come back up; re-probe with host_probe (action "status").'
              : 'the box powers off; reach it again only by rebooting it on site, unless it answers a wake packet (see power action "wake" or action "cycle", and note the NIC must be armed).';
          return toolText(
            `power ${h.name} (${action}): "${pw.command}" issued; ${exitLabel(pw.result)} -- ${tail} ${pw.note} Classification: ${hostClassification(h)}.`,
            { host: h.name, action, command: pw.command, exitCode: pw.result.code, signal: pw.result.signal, timedOut: pw.result.timedOut, stdout: pw.result.stdout, stderr: pw.result.stderr, truncated: pw.result.truncated, durationMs: pw.result.durationMs, note: pw.note, classification: usageOfResolvedHost(h) },
          );
        },
      }),
      p.actionMember({
        actions: ['cycle'],
        fields: {
          host: z.string().optional(),
          mode: z.enum(['shutdown', 'reboot']).default('shutdown'),
          mac: z.string().optional(),
          wake: z.boolean().default(true),
          force: z.boolean().default(true),
          confirm: z.enum(['yes']).optional().describe('Must be exactly "yes" or the tool refuses'),
          offWindowMs: z.number().int().min(5000).max(3600000).default(120000),
          onWindowMs: z.number().int().min(5000).max(3600000).default(300000),
          probeIntervalMs: z.number().int().min(1000).max(60000).default(5000),
        },
        run: async ({ host, mode, mac, wake, force, confirm, offWindowMs, onWindowMs, probeIntervalMs }) => {
          // Refuse before touching the store: an unconfirmed call must not even
          // register the machine it was aimed at.
          if (confirm !== 'yes') return powerRefusal('cycle', host);
          const h = p.requireHost(host);
          p.requireOs(h, 'power');
          // Boundary self-check (the phantom-cycle fix): the loopback/
          // shared-address guard used to live only inside power(), which the
          // cycle reaches asynchronously from issue() — by then start() had
          // already registered the cycle, so a refused self-target left a
          // phantom entry that the status action would list. Refuse here,
          // before anything is registered; power() keeps the same guard as
          // belt-and-braces.
          const refusal = selfTargetRefusal(h);
          if (refusal !== null) throw refusal;
          if (mac !== undefined && mac !== '' && !wake) {
            return toolText(
              `power cycle ${h.name}: mac given with wake=false — the MAC is ignored, the cycle will wait for the box to answer again on its own`,
              { host: h.name, ignored: 'mac' },
            );
          }
          const useMac = wake ? (mac ?? h.mac ?? undefined) : undefined;
          if (wake && useMac === undefined) {
            throw new ControlError(
              'BAD_ARGS',
              `power cycle ${h.name}: wake=true but no MAC is known for this host — pass mac, or register it with host_registry (action "remember", mac:...).`,
              { host: h.name },
              'get the MAC from the box itself (ip link / Get-NetAdapter) or from net (action "arp") while it is up, then host_registry (action "remember") to store it',
            );
          }
          const { snapshot, duplicate } = await p.powerOps.start({
            id: h.name,
            host: h.name,
            address: h.address,
            mac: useMac,
            mode,
            wake,
            force,
            offWindowMs,
            onWindowMs,
            intervalMs: probeIntervalMs,
            issue: async (kind, forced) => {
              const r = await p.power(h, kind, 30000, forced);
              // A dead channel (code null) is what powering off looks like from here, so
              // it is not a failure. A definite nonzero exit IS: the command was refused.
              if (r.result.code !== null && r.result.code !== 0) {
                throw new ControlError(
                  'REMOTE_ERROR',
                  `${r.command} on ${h.name} exited ${r.result.code}: ${(r.result.stderr || r.result.stdout || '').trim().slice(0, 200) || 'no output'}`,
                  { host: h.name, command: r.command, code: r.result.code },
                  'a nonzero shutdown exit usually means the transition was refused or already pending (Windows 1115 = a shutdown is already in progress and may be wedged); read the host event log rather than repeating the command',
                );
              }
            },
          });
          if (duplicate) {
            return toolText(
              `power cycle ${h.name}: NOT RE-ISSUED — a cycle is already running. ${snapshot.verdict}\n→ read power (action "status") ${h.name}; issuing another shutdown into a running cycle changes nothing except the risk.`,
              { host: h.name, duplicate: true, cycle: snapshot, hint: `power (action "status") ${h.name}` },
            );
          }
          const usage = usageOfResolvedHost(h);
          const caution =
            usage.usage === 'production'
              ? `\nCAUTION: ${h.name} is classified production${usage.explicit ? '' : ' by default (never classified)'} — anything served on it stopped for the duration of this cycle.`
              : '';
          return toolText(
            `power cycle ${h.name} started (${mode}${force ? ', forced' : ''}${mode === 'reboot' ? ', no wake (reboot mode)' : useMac ? `, wake via ${useMac}` : ', no wake'}): observing ${h.address} every ${probeIntervalMs}ms.\nclassification: ${hostClassification(h)}${caution}\n${describePowerCyclePolicy()}\nRead it with power (action "status") ${h.name}.`,
            { host: h.name, cycle: snapshot, duplicate: false, classification: usage, description: h.description ?? null },
          );
        },
      }),
      // The old wake-packet tool folded in as action `wake`. Per-member parameters preserved
      // exactly (mac required; observeMs 180000/15000..900000; probeIntervalMs
      // 5000/1000..60000) — deliberately not unified with the control members.
      // No confirm gate: a magic packet is not destructive.
      p.actionMember({
        actions: ['wake'],
        fields: {
          mac: z.string().min(1),
          broadcast: z.string().optional(),
          port: z.number().int().min(1).max(65535).optional(),
          address: z.string().optional(),
          observeMs: z.number().int().min(15000).max(900000).default(180000),
          probeIntervalMs: z.number().int().min(1000).max(60000).default(5000),
        },
        run: async ({ mac, broadcast, port, address, observeMs, probeIntervalMs }) => {
          if (address === undefined) {
            const results = await sendWake(mac, { broadcast, port });
            return toolText(
              `${wolSummary(mac, results)}\nNo address given, so nothing is observing the result. Pass address=<the IP it should answer on> and the server watches it, reports through power (action "status"), and refuses duplicate packets for you.`,
              { mac, results, observed: false },
            );
          }
          const { snapshot, duplicate } = await p.wakeWatch.start({
            mac,
            address,
            broadcast,
            port,
            timeoutMs: observeMs,
            intervalMs: probeIntervalMs,
          });
          if (duplicate) {
            return toolText(
              `wake ${mac}: NOT RE-SENT — a wake-watch is already running. ${wakeWatchText(snapshot)}\n→ poll power (action "status") instead of sending more packets; a magic packet does not boot a machine faster.`,
              { mac, duplicate: true, watch: snapshot, hint: 'poll power (action "status"); re-send only after a watch reports timeout, and then with address so it stays observed' },
            );
          }
          return toolText(
            `${wolSummary(mac, snapshot.sendResults)}\n${wakeWatchText(snapshot)}\n${describeWakeWatchPolicy()}`,
            { mac, results: snapshot.sendResults, watch: snapshot, duplicate: false },
          );
        },
      }),
      // The old cycle-status reader folded in as action `status`. Read-only, no confirm gate;
      // the optional id filter and both honesty clauses are preserved verbatim.
      p.actionMember({
        actions: ['status'],
        fields: {
          id: z.string().optional(),
        },
        run: async ({ id }) => {
          if (id !== undefined) {
            const cycle = p.powerOps.snapshot(id);
            if (cycle !== null) return toolText(`${cycle.id}: ${cycle.verdict}`, { cycle });
            const wake = p.wakeWatch.snapshot(id);
            if (wake !== null) return toolText(wakeWatchText(wake), { watch: wake });
            throw new ControlError(
              'BAD_ARGS',
              `no tracked cycle or wake-watch named "${id}"`,
              { id },
              'call power (action "status") with no id to list everything this server is tracking (a restart clears them)',
            );
          }
          const cycles = p.powerOps.list();
          const wakes = p.wakeWatch.list();
          if (cycles.length === 0 && wakes.length === 0) {
            return toolText('nothing tracked: no power cycles and no wake-watches in this server process (they do not survive a restart)', { cycles: [], watches: [] });
          }
          const lines: string[] = [];
          if (cycles.length > 0) lines.push(...cycles.map((c) => `${c.id}: ${c.verdict}`));
          if (wakes.length > 0) lines.push(...wakes.map(wakeWatchText));
          return toolText(lines.join('\n'), { cycles, watches: wakes });
        },
      }),
    ],
  );

  // ------------------------------------------------------------------- rdp --
  p.define(
    'rdp_connect',
    'Create or inspect an MsRdpEx RDP control for a host (action: connect/disconnect/status). IMPORTANT — this does NOT establish a working session on the control host: the in-process MsRdpEx control cannot reach a live session here (MsRdpEx Detours hooks only attach inside a real mstsc/msrdc process), so connect returns connected=false with the measured HRESULT (e.g. 0x80040111 = control class not registered) and never fakes success. The rdp_input actions act on an ALREADY-OPEN RDP window (class AxHostWindow) — for example one launched with mstsc — and do not create the session themselves.',
    {
      host: z.string().optional(),
      action: z.enum(['connect', 'disconnect', 'status']),
    },
    async ({ host, action }) => {
      const h = p.requireHost(host);
      const st = action === 'connect' ? p.rdp.connect(h) : action === 'disconnect' ? p.rdp.disconnect(h.name) : p.rdp.snapshot(h.name);
      return toolText(
        `rdp ${h.name}: connected=${st.connected} attempted=${st.attempted}${st.lastError ? ' lastError=' + st.lastError : ' (no error recorded)'}`,
        {
          state: st,
          inProcessLimitation: st.connected
            ? null
            : 'in-process MsRdpEx hosting cannot hold an RDP session on this machine; open an RDP window on the control host (e.g. mstsc) and the rdp_* tools act on that window',
          note: st.connected ? 'input-window handle recorded; the rdp_input actions (screenshot/click/key/type) can act on it' : 'No live session: this server cannot open a scripted RDP session in-process on this host. To drive a desktop, open an RDP window on the control machine first (e.g. mstsc); then the rdp_* tools act on that window. disconnect only clears our recorded state (MsRdpEx exports no terminate API).',
        },
      );
    },
  );

  // The input quartet collapses into one action tool; rdp_connect stays the
  // control plane. The merged tool is not vaguer than what it absorbed: every
  // field, default, refusal text, and payload stays schema-exact per action.
  // The in-process limitation disclosure lives in rdp_connect's
  // inProcessLimitation/note fields and is pinned byte-identically by
  // test/rdp-tools-characterization.test.ts.
  p.registerActionTool(
    'rdp_input',
    'Drive an ALREADY-OPEN RDP window (found by class "AxHostWindow", else the hwnd rdp_connect recorded for the host) — it cannot create a session: on the acceptance box rdp_connect does not connect, so there is usually no window unless one was opened with mstsc, and this server cannot open a scripted RDP session in-process. screenshot — PrintWindow the window to an absolute PNG path and write it with fs; refuses an existing outputPath unless overwrite:true. click — send a mouse-click window message (WM_*) to the window; coordinates are client-area relative. key — send a key window message: key is a VK name (ENTER, LEFT, F1, ...) or vk is a number, with optional modifiers for a hotkey. type — send WM_CHAR window messages for printable text. All four forward to a session that already exists and fail with BAD_ARGS when no window is recorded/open for this host; with several open windows and none recorded, they refuse rather than guess which session to drive. Run host_probe (action "status") / rdp_connect status first.',
    [
      p.actionMember({
        actions: ['screenshot'],
        fields: {
          host: z.string().optional(),
          outputPath: z.string().min(1).describe('Absolute path for the PNG file'),
          overwrite: z.boolean().optional().describe('Replace the file if it already exists (default false)'),
        },
        requiresDescription: ['screenshot'],
        run: async ({ host, outputPath, overwrite }) => {
          const h = p.requireHost(host);
          requireAbsolute(outputPath, 'outputPath');
          if (overwrite !== true && existsSync(outputPath)) {
            throw new ControlError('BAD_ARGS', `Output already exists: ${outputPath}. Pass overwrite:true to replace it.`, { outputPath });
          }
          const hwnd = p.rdpWindowHwnd(h.name);
          const png = captureWindowPng(hwnd);
          writeFileSync(outputPath, png);
          return toolText(`wrote ${png.length} bytes of PNG to ${outputPath} (window ${hwnd})`, { host: h.name, outputPath, hwnd, bytes: png.length });
        },
      }),

      p.actionMember({
        actions: ['click'],
        fields: {
          host: z.string().optional(),
          x: z.number().int().min(0).max(65535),
          y: z.number().int().min(0).max(65535),
          button: z.enum(['left', 'right', 'middle']).default('left'),
          doubleClick: z.boolean().default(false),
        },
        requiresDescription: ['click'],
        run: async ({ host, x, y, button, doubleClick }) => {
          const h = p.requireHost(host);
          const hwnd = p.rdpWindowHwnd(h.name);
          mouseClick(hwnd, x, y, button, doubleClick);
          return toolText(`clicked ${button} at ${x},${y} on window ${hwnd}`, { host: h.name, hwnd, x, y, button, doubleClick });
        },
      }),

      p.actionMember({
        actions: ['key'],
        fields: {
          host: z.string().optional(),
          key: z.string().optional(),
          vk: z.number().int().min(0).max(65535).optional(),
          modifiers: z.array(z.enum(['ctrl', 'alt', 'shift', 'win'])).default([]),
        },
        requiresDescription: ['key'],
        run: async ({ host, key, vk, modifiers }) => {
          const h = p.requireHost(host);
          const hwnd = p.rdpWindowHwnd(h.name);
          let code: number | undefined = vk;
          if (code === undefined) {
            if (!key) throw new ControlError('BAD_ARGS', 'give key (a VK name like ENTER) or vk (a number)');
            const mapped: number | undefined = VK[key.toUpperCase()];
            if (mapped === undefined) throw new ControlError('BAD_ARGS', `unknown key name: ${key}. Valid names include A–Z, 0–9, ENTER, ESC, TAB, SPACE, BACKSPACE, DELETE, INSERT, UP/DOWN/LEFT/RIGHT, HOME, END, PAGEUP, PAGEDOWN, F1–F12, and CTRL/ALT/SHIFT/WIN (used via modifiers). Or pass vk as a number.`, { key }, 'for printable text use the type action; the key action is for control keys and named hotkeys; vk accepts the raw virtual-key code');
            code = mapped;
          }
          if (modifiers.length > 0) hotkey(hwnd, modifiers, code);
          else keyPress(hwnd, code);
          return toolText(`key ${key ?? 'vk ' + code} sent to window ${hwnd}`, { host: h.name, hwnd, code, modifiers });
        },
      }),

      p.actionMember({
        actions: ['type'],
        fields: {
          host: z.string().optional(),
          text: z.string().min(1),
        },
        requiresDescription: ['type'],
        run: async ({ host, text }) => {
          const h = p.requireHost(host);
          const hwnd = p.rdpWindowHwnd(h.name);
          typeText(hwnd, text);
          return toolText(`typed ${text.length} chars to window ${hwnd}`, { host: h.name, hwnd, text });
        },
      }),
    ],
  );

  // ------------------------------------------------------- system events --
  // The four monitor tools collapse into one action tool. Per-member verbatim
  // payloads keep the merged tool as precise as the four it absorbed; the
  // payload-coherence objection that once blocked this merge dissolved with
  // them (see docs/AUDIT-STATE.md). Getter discipline is load-bearing here:
  // start's intervalMs path disposes and REPLACES the live monitor via
  // p.setEvents, so every run body must reach p.events INSIDE the callback —
  // a hoisted reference would talk to the orphaned monitor whose timers are
  // already dead.
  p.registerActionTool(
    'monitor',
    'Watch and drain system events. start — poll a host\'s system log (Windows event log critical/error/warning via Get-WinEvent; journald priority<=3 on Linux) every intervalMs; the first poll only baselines existing records and emits nothing, so only events occurring while watched are reported. RE-CALLING start WITH a new intervalMs is destructive and unconfirmed: it disposes the live monitor, resets EVERY watched host\'s baseline, and drops queued-but-undrained events — the result says so and names any host that failed to re-attach. Re-calling start without intervalMs for a watched host is a no-op. stop — stop polling a host; queued undrained events are dropped. list — list watched hosts and whether each has taken its baseline (primed) or is re-baselining (unprimed). events — drain and clear queued events (critical/error/warning) from all watched hosts or one host; returns immediately, possibly empty; call it on your own cadence. This is how monitored log events reach the caller: poll-based, never push — no push exists over stdio MCP. An empty drain from an unprimed host is NOT evidence of a quiet host.',
    [
      p.actionMember({
        actions: ['start'],
        fields: {
          host: z.string().min(1),
          intervalMs: z.number().int().min(5000).max(3600000).optional(),
        },
        requiresDescription: ['start'],
        run: async ({ host, intervalMs }) => {
          const h = p.requireHost(host);
          // The monitor's host map is a startup snapshot; the sticky store grows at
          // runtime, so hand it the freshly resolved host before starting. Without
          // this a host registered after boot (host_registry, or any host-scoped
          // reference) is refused with a misleading "no known OS".
          p.events.ensureHost(h);
          if (intervalMs !== undefined) {
            // The monitor holds one shared interval; recreating it at a new cadence
            // resets every watched host's baseline and drops queued-but-undrained
            // events. Say so rather than pretending the restart is free.
            const previous = p.events.listWatched().map((w) => w.name);
            p.events.dispose();
            p.setEvents(new EventMonitor(ssh, { intervalMs, hosts: hostMapOf(store.all(), cfg) }));
            const ok: string[] = [];
            const failed: string[] = [];
            // Start the subject host FIRST so an unrelated host that is down cannot
            // abort the call for the host this request is actually about.
            try {
              await p.events.start(h.name);
              ok.push(h.name);
            } catch (e) {
              failed.push(`${h.name}: ${e instanceof Error ? e.message : String(e)}`);
            }
            for (const name of previous) {
              if (name === h.name) continue;
              try {
                await p.events.start(name);
                ok.push(name);
              } catch (e) {
                failed.push(`${name}: ${e instanceof Error ? e.message : String(e)}`);
              }
            }
            const eff = p.events.getIntervalMs();
            const others = ok.filter((n) => n !== h.name);
            let line = `monitor ${h.name}: monitor re-created at every ${eff}ms (all watched-host baselines reset; previously queued events dropped).`;
            if (others.length) line += ` Re-watched other hosts: ${others.join(', ')}.`;
            if (failed.length) line += ` RESTART FAILED for: ${failed.join('; ')}.`;
            return toolText(`${line} Drain with the events action. ${describeEventSinkPolicy()}`, { host: h.name, intervalMs: eff, restartFailed: failed });
          }
          if (p.events.listWatched().some((w) => w.name === h.name)) {
            return toolText(`monitor ${h.name}: already watching every ${p.events.getIntervalMs()}ms (no-op; no new baseline). Drain with the events action.`, { host: h.name, intervalMs: p.events.getIntervalMs(), noop: true });
          }
          await p.events.start(h.name);
          return toolText(`monitor ${h.name}: watching every ${p.events.getIntervalMs()}ms; the first poll only baselines existing records, so only events after now are reported. Drain with the events action. ${describeEventSinkPolicy()}`, { host: h.name, intervalMs: p.events.getIntervalMs() });
        },
      }),

      p.actionMember({
        actions: ['stop'],
        fields: {
          host: z.string().min(1),
        },
        requiresDescription: ['stop'],
        run: async ({ host }) => {
          const h = p.requireHost(host);
          if (!p.events.listWatched().some((w) => w.name === h.name)) {
            throw new ControlError('BAD_ARGS', `host "${h.name}" is not being watched; nothing to stop. The list action shows which hosts are watched.`, { host: h.name, watched: p.events.listWatched() }, 'run the list action to see watched hosts, or the start action to begin watching this one');
          }
          p.events.stop(h.name);
          return toolText(`monitor ${h.name}: stopped (any queued undrained events were dropped)`, { host: h.name });
        },
      }),

      p.actionMember({
        actions: ['list'],
        fields: {},
        run: async () => {
          const list = p.events.listWatched();
          return toolText(
            list.length === 0
              ? 'no hosts are being watched'
              : list.map((w) => `${w.name} (${w.primed ? 'primed' : 'unprimed - re-baselining'})`).join('\n'),
            { watched: list },
          );
        },
      }),

      p.actionMember({
        actions: ['events'],
        fields: {
          host: z.string().optional(),
        },
        run: async ({ host }) => {
          if (host !== undefined) {
            const h = p.requireHost(host);
            if (!p.events.listWatched().some((w) => w.name === h.name)) {
              const watched = p.events.listWatched();
              throw new ControlError('BAD_ARGS', `host "${h.name}" is not being watched (watched: ${watched.map((w) => w.name).join(', ') || 'none'}); an empty drain here does not mean "no events", it means this host is not monitored.`, { host: h.name, watched }, 'start this host first (the start action), then drain');
            }
            const one = p.events.drainEvents(h.name);
            const dropped = p.events.getDroppedCount(h.name);
            const dropNote = dropped > 0 ? `\n(+${dropped} older event(s) dropped by the 500-deep queue cap since this host was watched)` : '';
            // MON-3: "no new events" is only a quiet-host claim once the baseline
            // is taken. An UNPRIMED host cannot queue anything yet (its last poll
            // was unusable and it re-baselines), so an empty drain there means
            // "nothing CAN be queued yet", not "nothing happened". Say which one
            // this is, in the text line (single-block clients see only that) and
            // in structuredContent.
            const watchedEntry = p.events.listWatched().find((w) => w.name === h.name);
            const primed = watchedEntry?.primed === true;
            const head = one.map(formatEvent).join('\n');
            let body: string;
            if (head !== '') {
              body = head;
            } else if (primed) {
              body = `no new events from ${h.name} since the last drain`;
            } else {
              body = `no queued events from ${h.name} - but ${h.name} is watched and NOT YET PRIMED: its baseline poll was unusable (failed/timed-out/unparseable) and it re-baselines on the next tick, so until a poll succeeds no events can be queued at all. This empty drain is NOT evidence of a quiet host.`;
            }
            return toolText(body + dropNote, { count: one.length, dropped, primed, events: one });
          }
          const evs = p.events.drainEvents();
          const watched = p.events.listWatched();
          if (watched.length === 0) {
            throw new ControlError('BAD_ARGS', 'no hosts are being watched, so there are no events to drain; run the start action first.', { watched: [] }, 'the start action begins watching; events arrive via subsequent drains with the events action');
          }
          const dropped = p.events.getDroppedCount();
          const dropNote = dropped > 0 ? `\n(+${dropped} older event(s) dropped by the 500-deep queue cap across watched hosts)` : '';
          // MON-3 on the all-hosts path too: name the watched-but-unprimed hosts
          // so an empty drain there cannot read as "every watched host is quiet".
          const unprimed = watched.filter((w) => !w.primed).map((w) => w.name);
          const primeNote =
            unprimed.length > 0
              ? `\nNOTE: not yet primed (re-baselining; no events can be queued until a usable poll): ${unprimed.join(', ')}`
              : '';
          return toolText((evs.map(formatEvent).join('\n') || 'no new events since the last drain') + primeNote + dropNote, {
            count: evs.length,
            dropped,
            events: evs,
            watched,
          });
        },
      }),
    ],
  );

  // ------------------------------------------------------------------ adb --
  // Consolidated (lead ruling, tool-merge mandate): the 25 single-action adb
  // tools became 7 action tools sharing one schema pattern —
  // { description?, args: <discriminated union on "action"> }. `description`
  // is the top-level first key (the operator-facing intent line); it is
  // optional in the schema and REQUIRED per action for state-changing
  // actions via the refine in registerActionTool. `adb_exec` stays
  // standalone: a command-executing surface is not hidden as one branch of a
  // multi-action tool. Every absorbed tool keeps its parameters, its
  // description's substance, its handler body, and its result shape; the
  // union is capped at 8 branches per tool, with parameter-identical actions
  // coalesced into one enum-discriminator branch (the precedent is the old
  // adb_media's 11-value action enum in a single flat schema).
  const serialArg = z.string().min(1).describe('adb device serial (from adb_device status)');
  const tm15 = z.number().int().min(100).max(120000).default(15000);
  const summarize = (n: UiNode) => ({
    text: n.text || undefined,
    desc: n.desc || undefined,
    id: n.resourceId || undefined,
    class: n.className,
    clickable: n.clickable,
    enabled: n.enabled,
    center: [n.centerX, n.centerY],
    bounds: n.bounds,
  });
  const targetFrom = (a: { text?: string; desc?: string; id?: string; className?: string; contains?: boolean }): UiTarget => ({
    text: a.text,
    desc: a.desc,
    id: a.id,
    className: a.className,
    contains: a.contains,
  });
  const hasSelector = (a: UiTarget): boolean =>
    a.text !== undefined || a.desc !== undefined || a.id !== undefined || a.className !== undefined;

  // Standalone by ruling: shell execution keeps its own tool. Takes the
  // intent `description` as a required first key (state-changing surface).
  p.define(
    'adb_exec',
    'Run a shell command on an adb-connected Android device (adb -s <serial> shell); returns stdout/stderr/exit; timeouts kill the adb child.',
    {
      description: z.string().min(1).max(200).describe(INTENT_DESCRIPTION),
      serial: z.string().min(1),
      command: z.string().min(1),
      timeoutMs: z.number().int().min(100).max(120000).default(30000),
    },
    async ({ serial, command, timeoutMs }) => {
      const res = await adbExec(serial, command, timeoutMs);
      if (res.missing) return toolError('CAPABILITY_UNAVAILABLE', `adb not installed: cannot run "${command}" on ${serial}`, { serial, command }, 'install Android platform-tools and put it on PATH, or set CONTROL_MCP_ADB_PATH to the adb binary; run adb_device status to see which path control-mcp resolved');
      return toolText(`adb exec ${serial}: exit ${res.code ?? 'n/a'}` + outputPreview(res), { serial, command, ...res });
    },
  );

  p.registerActionTool(
    'adb_device',
    'Device state, inventory, and control for one Android device. status — probe the local adb CLI and list connected devices with serial/state/model (honestly reports adb not installed as available:false rather than failing); state — compact health/power snapshot (battery level/status/plugged/temperature, wakefulness + screen state + doze, airplane mode, brightness/mode, free space on /data; each section read independently, a field the dump did not yield is null, never guessed); current_app — foreground package and activity via dumpsys window mCurrentFocus (where you are, before/after a navigation); root — restart adbd as root (a device that refuses is reported, not hidden); apps — installed-package inventory (all | system | third_party); open_app — launch by package via the monkey launcher intent (cannot be MIME-hijacked; verifies the launch); open_url — open an http(s) URL (browserPackage pins the handler so a rogue MIME registration cannot swallow the link); settings — read (no value) or write (with value) a system|secure|global settings key (a write reads the value back, so success is measured); key — a named Android key event (home, back, recents, enter, search, menu, power, volume_up/down/mute, media_*, dpad_*, delete, tab, escape) or a raw numeric code; preset — a common one-shot device action so operators need not memorise key codes or shell incantations (camera_front re-reads the hierarchy to CONFIRM the flip landed, not assume).',
    [
      p.actionMember({
        actions: ['status'],
        fields: {},
        run: async () => {
          const bin = adbBinInfo();
          const binLabel = bin.source === 'path' ? 'adb (resolved via PATH)' : bin.bin;
          const probe = await adbAvailable();
          if (!probe.available) {
            return toolText(`adb unavailable: ${probe.error}`, { available: false, error: probe.error, adbBinary: bin.bin, adbBinarySource: bin.source, probedPaths: bin.checked });
          }
          const devices = await listDevices();
          return toolText(
            `adb ${probe.version ?? 'unknown version'} (binary: ${binLabel}); ${devices.length} device(s)` + (devices.length ? '\n' + devices.map((d) => `${d.serial} ${d.state}${d.model ? ' model=' + d.model : ''}`).join('\n') : ''),
            { available: true, version: probe.version, adbBinary: bin.bin, adbBinarySource: bin.source, probedPaths: bin.checked, devices },
          );
        },
      }),
      // state / current_app / root take exactly the same parameters
      // (serial, timeoutMs), so they share one enum-discriminator branch.
      // root is state-changing: it requires the intent description.
      p.actionMember({
        actions: ['state', 'current_app', 'root'],
        fields: { serial: serialArg, timeoutMs: tm15 },
        requiresDescription: ['root'],
        run: async ({ action, serial, timeoutMs }) => {
          if (action === 'root') {
            const r = await adminRoot(serial, timeoutMs);
            return toolText(`adb root ${serial}: ${r.ok ? 'ok' : 'refused'} -- ${r.output.slice(0, 300)}`, { serial, ok: r.ok, output: r.output });
          }
          if (action === 'current_app') {
            const app = await currentApp(serial, timeoutMs);
            return toolText(`${serial} foreground: ${app.package ?? 'unknown'}/${app.activity ?? '?'}`, { serial, package: app.package, activity: app.activity, focus: app.focus });
          }
          const s = await deviceState(serial, timeoutMs);
          const parts: string[] = [];
          const bat: string[] = [];
          if (s.battery.status !== null) bat.push(s.battery.status);
          if (s.battery.plugged !== null) bat.push(s.battery.plugged);
          if (s.battery.temperatureC !== null) bat.push(`${s.battery.temperatureC}°C`);
          if (s.battery.level !== null) parts.push(`battery ${s.battery.level}%${bat.length ? ` (${bat.join(', ')})` : ''}`);
          else if (bat.length) parts.push(`battery ${bat.join(', ')}`);
          const pw: string[] = [];
          if (s.power.wakefulness !== null) pw.push(s.power.wakefulness);
          if (s.power.screenOn !== null) pw.push(s.power.screenOn ? 'screenOn' : 'screenOff');
          if (s.power.doze !== null) pw.push(`doze:${s.power.doze}`);
          if (pw.length) parts.push(pw.join(', '));
          if (s.airplaneModeOn !== null) parts.push(`airplane ${s.airplaneModeOn ? 'on' : 'off'}`);
          const br: string[] = [];
          if (s.screenBrightness !== null) br.push(`brightness ${s.screenBrightness}`);
          if (s.screenBrightnessMode !== null) br.push(s.screenBrightnessMode === '1' ? 'auto' : s.screenBrightnessMode === '0' ? 'manual' : `mode:${s.screenBrightnessMode}`);
          if (br.length) parts.push(br.join('/'));
          if (s.dataFreeMb !== null) parts.push(`/data ${s.dataFreeMb >= 1024 ? `${(s.dataFreeMb / 1024).toFixed(1)} GB` : `${s.dataFreeMb} MB`} free`);
          const failedNote = s.failed.length ? ` (unavailable: ${s.failed.join(', ')})` : '';
          return toolText(`${serial} : ${parts.length ? parts.join(', ') : 'no state field could be read'}${failedNote}`, { ...s });
        },
      }),
      p.actionMember({
        actions: ['apps'],
        fields: { serial: serialArg, scope: z.enum(['all', 'system', 'third_party']).default('all'), timeoutMs: tm15 },
        run: async ({ serial, scope, timeoutMs }) => {
          const pkgs = await listApps(serial, scope as AppsScope, timeoutMs);
          return toolText(`${pkgs.length} ${scope} package(s) on ${serial}:\n` + pkgs.join('\n'), { serial, scope, count: pkgs.length, packages: pkgs });
        },
      }),
      p.actionMember({
        actions: ['open_app'],
        fields: { serial: serialArg, package: z.string().min(1), timeoutMs: tm15 },
        run: async ({ serial, package: pkg, timeoutMs }) => {
          const r = await launchApp(serial, pkg, timeoutMs);
          if (!r.ok) return toolError('REMOTE_ERROR', `launch of ${pkg} did not confirm: ${r.output.slice(0, 200)}`, { package: pkg, output: r.output }, 'confirm the package is installed with adb_device apps and that it has a launcher activity');
          return toolText(`launched ${pkg} on ${serial}`, { serial, package: pkg, output: r.output });
        },
      }),
      p.actionMember({
        actions: ['open_url'],
        fields: { serial: serialArg, url: z.string().min(4), browserPackage: z.string().min(1).optional(), timeoutMs: tm15 },
        run: async ({ serial, url, browserPackage, timeoutMs }) => {
          const r = await openUrl(serial, url, browserPackage, timeoutMs);
          if (!r.ok) return toolError('REMOTE_ERROR', `adb_device open_url ${url.slice(0, 80)} did not confirm: ${r.output.slice(0, 200)}`, { url: url.slice(0, 80), output: r.output }, browserPackage ? 'the browserPackage may not handle VIEW — try without it or check adb_device apps' : 'pass browserPackage (e.g. com.android.chrome) to pin a handler');
          return toolText(`opened ${url.slice(0, 80)} on ${serial}${browserPackage ? ` via ${browserPackage}` : ''}`, { serial, url, browserPackage: browserPackage ?? null, output: r.output });
        },
      }),
      p.actionMember({
        actions: ['settings'],
        fields: { serial: serialArg, namespace: z.enum(['system', 'secure', 'global']), key: z.string().min(1), value: z.string().optional(), timeoutMs: tm15 },
        requiresDescription: ['settings'],
        run: async ({ serial, namespace, key, value, timeoutMs }) => {
          if (value === undefined) {
            const v = await getSetting(serial, namespace as SettingsNs, key, timeoutMs);
            return toolText(`${namespace}/${key} = ${v === null ? '(unset)' : v}`, { serial, namespace, key, value: v });
          }
          const r = await putSetting(serial, namespace as SettingsNs, key, value, timeoutMs);
          return toolText(`settings put ${namespace}/${key}: wrote "${r.written}", read-back "${r.readBack}"`, { serial, namespace, key, written: r.written, readBack: r.readBack, matched: r.readBack === r.written });
        },
      }),
      p.actionMember({
        actions: ['key'],
        fields: { serial: serialArg, key: z.string().min(1), timeoutMs: tm15 },
        run: async ({ serial, key, timeoutMs }) => {
          const code = resolveKeyCode(key);
          if (code === null) return toolError('BAD_ARGS', `unknown key "${key}"`, { key }, `known keys: ${knownKeyNames().join(', ')} — or pass a numeric key code`);
          await inputKey(serial, code, timeoutMs);
          return toolText(`sent key "${key}" (code ${code}) to ${serial}`, { serial, key, code });
        },
      }),
      p.actionMember({
        actions: ['preset'],
        fields: { serial: serialArg, preset: z.enum(UI_PRESETS), timeoutMs: z.number().int().min(1000).max(60000).default(20000) },
        run: async ({ serial, preset, timeoutMs }) => {
          const r = await runUiPreset(serial, preset as UiPreset, timeoutMs);
          if (!r.ok) return toolError('REMOTE_ERROR', `preset "${preset}" ran but was not verified: ${r.detail}`, { preset, observed: r.observed }, 'capture adb_media screencap or adb_ui dump to see the real on-screen state before retrying');
          return toolText(`preset ${preset}: ${r.detail}${r.observed ? ` — ${r.observed}` : ''}`, { serial, ...r });
        },
      }),
    ],
  );

  p.registerActionTool(
    'adb_input',
    'Input injection on the Android device screen via `input`: tap at (x,y); swipe from (x1,y1) to (x2,y2) over durationMs; or type text — restricted to [A-Za-z0-9 ._-] (spaces become %s) so no control characters can reach the shell.',
    [
      p.actionMember({
        actions: ['tap'],
        fields: { serial: serialArg, x: z.number().int().min(0).max(65535), y: z.number().int().min(0).max(65535), timeoutMs: tm15 },
        run: async ({ serial, x, y, timeoutMs }) => {
          await inputTap(serial, x, y, timeoutMs);
          return toolText(`tapped ${x},${y} on ${serial}`, { serial, x, y });
        },
      }),
      p.actionMember({
        actions: ['swipe'],
        fields: {
          serial: serialArg,
          x1: z.number().int().min(0).max(65535),
          y1: z.number().int().min(0).max(65535),
          x2: z.number().int().min(0).max(65535),
          y2: z.number().int().min(0).max(65535),
          durationMs: z.number().int().min(1).max(60000).default(300),
          timeoutMs: tm15,
        },
        run: async ({ serial, x1, y1, x2, y2, durationMs, timeoutMs }) => {
          await inputSwipe(serial, x1, y1, x2, y2, durationMs, timeoutMs);
          return toolText(`swiped ${x1},${y1} -> ${x2},${y2} over ${durationMs}ms on ${serial}`, { serial, x1, y1, x2, y2, durationMs });
        },
      }),
      p.actionMember({
        actions: ['type'],
        fields: { serial: serialArg, text: z.string().min(1), timeoutMs: tm15 },
        run: async ({ serial, text, timeoutMs }) => {
          await inputText(serial, text, timeoutMs);
          return toolText(`typed ${text.length} chars on ${serial}`, { serial, length: text.length });
        },
      }),
    ],
  );

  // ------------------------------------------- adb UI control & device ops --
  // These mirror the browser-mcp affordance model (snapshot / find / click by
  // target / press / goto) so the same workflow applies to a real device, and
  // every screen action targets parsed uiautomator nodes instead of guessed
  // pixel coordinates.
  p.registerActionTool(
    'adb_ui',
    'Selector-driven UI control over the parsed uiautomator hierarchy (the browser-control model on a real device): dump — snapshot the UI to a structured element tree (text, content-desc, resource-id, class, clickable and centre/bounds for every node; the foundation for selector-based control); find — matching nodes by text, content-desc, resource-id, or class (substring or exact), with centre coordinates; tap — tap a node BY SELECTOR (dump, resolve, tap its centre; self-correcting versus guessed pixel coordinates); set_text — focus a field by selector and type into it (honest limitation: input APPENDS and cannot reliably select-all across keyboards, so clear the field first if a replace is required).',
    [
      p.actionMember({
        actions: ['dump'],
        fields: { serial: serialArg, limit: z.number().int().min(1).max(400).default(200), timeoutMs: z.number().int().min(1000).max(60000).default(20000) },
        run: async ({ serial, limit, timeoutMs }) => {
          const nodes = await dumpUi(serial, timeoutMs);
          const shown = nodes.slice(0, limit);
          return toolText(
            `UI dump ${serial}: ${nodes.length} node(s)${nodes.length > shown.length ? ` (showing ${shown.length})` : ''}\n` +
              shown.map((n) => `[${n.centerX},${n.centerY}] ${n.className.split('.').pop()}${n.text ? ` text="${n.text}"` : ''}${n.desc ? ` desc="${n.desc}"` : ''}${n.resourceId ? ` id=${n.resourceId}` : ''}${n.clickable ? ' CLICKABLE' : ''}`).join('\n'),
            { serial, total: nodes.length, shown: shown.length, truncated: nodes.length > shown.length, nodes: shown.map(summarize) },
          );
        },
      }),
      p.actionMember({
        actions: ['find'],
        fields: {
          serial: serialArg,
          text: z.string().min(1).optional(),
          desc: z.string().min(1).optional(),
          id: z.string().min(1).optional(),
          className: z.string().min(1).optional(),
          contains: z.boolean().default(true).describe('substring match (default); set false for exact equality'),
          timeoutMs: z.number().int().min(1000).max(60000).default(20000),
        },
        run: async ({ serial, text, desc, id, className, contains, timeoutMs }) => {
          const t = targetFrom({ text, desc, id, className, contains });
          if (!hasSelector(t)) return toolError('BAD_ARGS', 'adb_ui find needs at least one of text, desc, id, or className', {}, 'pass text, desc (content-description), id (resource-id), or className to search for');
          const nodes = await dumpUi(serial, timeoutMs);
          const found = findUiNodes(nodes, t);
          return toolText(
            found.length ? `${found.length} match(es) on ${serial}:\n` + found.map((n) => `[${n.centerX},${n.centerY}] ${n.className.split('.').pop()}${n.text ? ` text="${n.text}"` : ''}${n.desc ? ` desc="${n.desc}"` : ''} click=${n.clickable}`).join('\n') : `no elements match on ${serial}`,
            { serial, count: found.length, matches: found.map(summarize) },
          );
        },
      }),
      p.actionMember({
        actions: ['tap'],
        fields: {
          serial: serialArg,
          text: z.string().min(1).optional(),
          desc: z.string().min(1).optional(),
          id: z.string().min(1).optional(),
          className: z.string().min(1).optional(),
          contains: z.boolean().default(true),
          index: z.number().int().min(0).optional().describe('which match to tap when several match (0-based); defaults to the first clickable'),
          timeoutMs: z.number().int().min(1000).max(60000).default(20000),
        },
        run: async ({ serial, text, desc, id, className, contains, index, timeoutMs }) => {
          const t = targetFrom({ text, desc, id, className, contains });
          if (!hasSelector(t)) return toolError('BAD_ARGS', 'adb_ui tap needs at least one of text, desc, id, or className', {}, 'identify the element with text/desc/id/className; run adb_ui dump first to see the tree');
          const nodes = await dumpUi(serial, timeoutMs);
          const found = findUiNodes(nodes, t);
          if (found.length === 0) {
            const hints = nodes.filter((n) => n.clickable && (n.text || n.desc)).slice(0, 12).map((n) => (n.text || n.desc));
            return toolError('BAD_ARGS', `no element matches the selector on ${serial}`, { selector: t }, `pick one of the on-screen controls: ${hints.join(' | ') || 'no labelled controls found — the screen may be animating or secure; retry after adb_media screencap confirms the state'}`);
          }
          const clickableFirst = [...found].sort((a, b) => Number(b.clickable) - Number(a.clickable));
          const chosen = index !== undefined ? found[index] : clickableFirst[0];
          if (!chosen) return toolError('BAD_ARGS', `index ${index} is out of range: ${found.length} match(es)`, { index, count: found.length });
          await inputTap(serial, chosen.centerX, chosen.centerY, timeoutMs);
          return toolText(
            `tapped ${chosen.className.split('.').pop()} at [${chosen.centerX},${chosen.centerY}] on ${serial}${chosen.text ? ` text="${chosen.text}"` : ''}${chosen.desc ? ` desc="${chosen.desc}"` : ''}${found.length > 1 ? ` (${found.length} matched, tapped ${index ?? 'first-clickable'})` : ''}`,
            { serial, center: [chosen.centerX, chosen.centerY], matched: found.length, node: summarize(chosen) },
          );
        },
      }),
      p.actionMember({
        actions: ['set_text'],
        fields: {
          serial: serialArg,
          text: z.string().min(1).optional(),
          desc: z.string().min(1).optional(),
          id: z.string().min(1).optional(),
          className: z.string().min(1).optional(),
          contains: z.boolean().default(true),
          value: z.string().min(1).describe('text to type into the focused field ([A-Za-z0-9 ._-] only)'),
          timeoutMs: z.number().int().min(1000).max(60000).default(20000),
        },
        run: async ({ serial, text, desc, id, className, contains, value, timeoutMs }) => {
          const t = targetFrom({ text, desc, id, className, contains });
          if (!hasSelector(t)) return toolError('BAD_ARGS', 'adb_ui set_text needs a selector for the field', {}, 'identify the input field with text/desc/id/className');
          const nodes = await dumpUi(serial, timeoutMs);
          const found = findUiNodes(nodes, t);
          if (found.length === 0) return toolError('BAD_ARGS', `no field matches the selector on ${serial}`, { selector: t }, 'run adb_ui dump to find the input node, then retry');
          await setTextField(serial, found[0], value, timeoutMs);
          return toolText(`typed ${value.length} chars into ${found[0].className.split('.').pop()} on ${serial} (appended)`, { serial, node: summarize(found[0]), typed: value.length });
        },
      }),
    ],
  );

  p.registerActionTool(
    'adb_files',
    'Device filesystem access: ls — list a device directory (name/type/size/mode/mtime entries; parses ls -l; absolute device path, e.g. /sdcard/DCIM/Camera); pull — copy a file FROM the device to an absolute local path (streamed via adb pull; verifies the local file afterwards; refuses an existing localPath unless overwrite:true); push — copy a local file TO the device (streamed via adb push; requires an existing absolute localPath and an absolute device remotePath). push changes the device and requires the intent description.',
    [
      p.actionMember({
        actions: ['ls'],
        fields: { serial: serialArg, remotePath: z.string().min(1), timeoutMs: tm15 },
        run: async ({ serial, remotePath, timeoutMs }) => {
          const entries = await listDir(serial, remotePath, timeoutMs);
          return toolText(`${entries.length} entr(y|ies) in ${remotePath}:\n` + entries.map((e) => `${e.type}  ${String(e.size).padStart(10)}B  ${e.mtime}  ${e.name}`).join('\n'), { serial, remotePath, count: entries.length, entries });
        },
      }),
      p.actionMember({
        actions: ['pull'],
        fields: { serial: serialArg, remotePath: z.string().min(1), localPath: z.string().min(1), overwrite: z.boolean().optional().describe('Replace the file if it already exists (default false)'), timeoutMs: z.number().int().min(1000).max(600000).default(60000) },
        run: async ({ serial, remotePath, localPath, overwrite, timeoutMs }) => {
          requireAbsolute(localPath, 'localPath');
          if (overwrite !== true && existsSync(localPath)) {
            throw new ControlError('BAD_ARGS', `Local destination already exists: ${localPath}. Pass overwrite:true to replace it.`, { localPath });
          }
          const r = await pullFile(serial, remotePath, localPath, timeoutMs);
          return toolText(`pulled ${remotePath} -> ${localPath} (${r.bytes} bytes)`, { serial, remotePath, localPath, bytes: r.bytes });
        },
      }),
      p.actionMember({
        actions: ['push'],
        fields: { serial: serialArg, localPath: z.string().min(1), remotePath: z.string().min(1), timeoutMs: z.number().int().min(1000).max(600000).default(60000) },
        requiresDescription: ['push'],
        run: async ({ serial, localPath, remotePath, timeoutMs }) => {
          requireAbsolute(localPath, 'localPath');
          const r = await pushFile(serial, localPath, remotePath, timeoutMs);
          return toolText(`pushed ${localPath} -> ${remotePath} (${r.bytes} bytes)`, { serial, localPath, remotePath, bytes: r.bytes });
        },
      }),
    ],
  );

  // Unit 4 of the consolidation campaign: the screen capture/recording
  // actions joined the media tool — parameters, bounds, defaults, and bodies
  // verbatim from the absorbed tool. Note the two timeoutMs schemas differ
  // by design (tm15 for screencap; the record-shaped 3000..240000 /
  // default-30000 for screenrecord): kept per action exactly as absorbed,
  // nothing averaged. adb_input/adb_ui stay separate by ruling (both expose
  // `tap`; forcing that merge would be a public-vocabulary change).
  p.registerActionTool(
    'adb_media',
    'Control the active media session (audio playback) — cmd media_session dispatch routes to the live session with a keyevent fallback, and every control returns the resulting now-playing state: play, pause, play-pause, next, previous, stop, rewind, fast-forward, volume_up, volume_down, mute. The state action reads the session (whether something is playing and its state/title/artist/package — best-effort; formats vary by OEM). Screen capture and recording to absolute local paths: screencap — capture the device screen to a PNG (screencap -p streamed via exec-out; validates the PNG signature AND the trailing IEND chunk before writing; refuses an existing outputPath unless overwrite:true); screenrecord — a bounded silent video clip (max 180s/run) to an MP4. Honest limits: Android screenrecord captures NO audio, and live streaming needs a scrcpy bridge, which this server does not provide.',
    [
      p.actionMember({
        // Same 11-value action enum the old adb_media exposed in one flat
        // schema — kept verbatim; the parameters are shared, so one branch.
        actions: ['play', 'pause', 'play-pause', 'next', 'previous', 'stop', 'rewind', 'fast-forward', 'volume_up', 'volume_down', 'mute'],
        fields: { serial: serialArg, timeoutMs: tm15 },
        run: async ({ action, serial, timeoutMs }) => {
          const r = await mediaControl(serial, action, timeoutMs);
          return toolText(`media ${action} on ${serial} via ${r.via}; now ${r.nowPlaying.active ? 'PLAYING' : 'not playing'}${r.nowPlaying.title ? `: ${r.nowPlaying.title}` : ''}`, { serial, action, via: r.via, nowPlaying: r.nowPlaying });
        },
      }),
      p.actionMember({
        actions: ['state'],
        fields: { serial: serialArg, timeoutMs: tm15 },
        run: async ({ serial, timeoutMs }) => {
          const np = await nowPlaying(serial, timeoutMs);
          return toolText(np.active ? `playing${np.title ? `: ${np.title}` : ''}${np.artist ? ` — ${np.artist}` : ''}${np.package ? ` (${np.package})` : ''}` : `no active media session on ${serial}`, { serial, ...np });
        },
      }),
      p.actionMember({
        actions: ['screencap'],
        fields: { serial: serialArg, outputPath: z.string().min(1), overwrite: z.boolean().optional().describe('Replace the file if it already exists (default false)'), timeoutMs: tm15 },
        run: async ({ serial, outputPath, overwrite, timeoutMs }) => {
          requireAbsolute(outputPath, 'outputPath');
          if (overwrite !== true && existsSync(outputPath)) {
            throw new ControlError('BAD_ARGS', `Output already exists: ${outputPath}. Pass overwrite:true to replace it.`, { outputPath });
          }
          const png = await screencapPng(serial, timeoutMs);
          writeFileSync(outputPath, png);
          return toolText(`wrote ${png.length} bytes of PNG to ${outputPath}`, { serial, outputPath, bytes: png.length });
        },
      }),
      p.actionMember({
        actions: ['screenrecord'],
        fields: { serial: serialArg, outputPath: z.string().min(1), durationMs: z.number().int().min(500).max(180000).default(5000), bitRateMbps: z.number().int().min(1).max(60).default(4), timeoutMs: z.number().int().min(3000).max(240000).default(30000) },
        run: async ({ serial, outputPath, durationMs, bitRateMbps, timeoutMs }) => {
          requireAbsolute(outputPath, 'outputPath');
          const eff = Math.min(240000, Math.max(timeoutMs, durationMs + 30000));
          const r = await recordScreen(serial, outputPath, durationMs, bitRateMbps, eff);
          return toolText(`recorded ${r.durationMs}ms clip -> ${r.localPath} (${r.bytes} bytes) — ${r.note}`, { serial, outputPath, bytes: r.bytes, durationMs: r.durationMs, note: r.note });
        },
      }),
    ],
  );

  // ------------------------------------------------------- key rotation ----
  p.define(
    'key_rotate',
    'Inspect or drive control-mcp managed SSH key rotation for one host. status: read-only lineage table (no connection is made). rotate: force a rotation now — ignores the 7-day age gate, injects the new public key remotely, and verifies with a real authentication attempt before any local commit. purge: remove retired keys past their retention window from the remote authorized_keys and the local lineage (respects purgeAt; the force variant is deliberately not exposed). Results are reported as measured: a skipped, partial, or failed rotation is never presented as a completed one.',
    {
      description: z.string().min(1).max(200).describe(INTENT_DESCRIPTION),
      host: z.string().describe('Host name / keys-registry id, e.g. "x1-sshd"'),
      action: z.enum(['status', 'rotate', 'purge']).describe('status = lineage table (read-only); rotate = force rotation; purge = purge due retired keys'),
    },
    async ({ host, action }) => {
      if (action === 'status') {
        let reg;
        try {
          reg = loadRegistry(host);
        } catch (err) {
          const m = err instanceof Error ? err.message : String(err);
          return toolText(`key_rotate status ${host}: registry unreadable (${m})`, { host, action, managed: false, error: m });
        }
        if (!reg) {
          return toolText(`key_rotate status ${host}: no key registry — this host is not under rotation management`, { host, action, managed: false });
        }
        const nowMs = Date.now();
        // `active` may store the bare key id ("k001") or the full file name
        // ("k001.ed25519"); activeEntry() is the canonical matcher.
        const activeFile = activeEntry(reg)?.file;
        const rows = reg.lineage.map((e) => ({
          file: e.file,
          status: e.status,
          active: activeFile !== undefined && e.file === activeFile,
          createdAt: e.createdAt,
          ageDays: Math.round(((nowMs - Date.parse(e.createdAt)) / DAY_MS) * 10) / 10,
          comment: e.comment,
          retiredAt: e.retiredAt === undefined ? null : new Date(e.retiredAt).toISOString(),
          purgeAt: e.purgeAt === undefined ? null : new Date(e.purgeAt).toISOString(),
          purgedAt: e.purgedAt === undefined ? null : new Date(e.purgedAt).toISOString(),
          pubBlob: `${e.pubBlob.slice(0, 16)}…`,
        }));
        return toolText(
          `key_rotate status ${host}: active=${reg.active}; ` +
            rows.map((r) => `${r.file} [${r.status}${r.active ? '*' : ''}] age=${r.ageDays}d purgeAt=${r.purgeAt ?? '-'}`).join('; '),
          { host, action, managed: true, active: reg.active, lineage: rows },
        );
      }
      // rotate / purge need a live channel to the host: resolve it, then build
      // one-shot adapters (never the pooled transport — see keys/rotate.ts).
      const h = p.requireHost(host);
      const ssh = h.ssh;
      const pkp = ssh?.privateKeyPath;
      const user = ssh?.user;
      if (!pkp || !user) {
        return toolText(
          `key_rotate ${action} ${h.name}: not rotation-managed — the host needs ssh.user and ssh.privateKeyPath inside its keys dir (set via host_registry)`,
          { host: h.name, action, performed: false },
        );
      }
      const adapters = createSshAdapters({ address: h.address, port: ssh?.port ?? 22, username: user, privateKeyPath: pkp });
      if (action === 'rotate') {
        const outcome = await rotateForce({ hostName: host, privateKeyPath: pkp, remoteAuthKeysPath: psSshdAuthKeysPath() }, adapters);
        return keyRotateResult(h.name, outcome);
      }
      const outcome = await purgeDue({ hostName: host, remoteAuthKeysPath: psSshdAuthKeysPath() }, adapters);
      return keyPurgeResult(h.name, outcome);
    },
  );

  // Disposal handle for index.ts: stops every EventMonitor poll, wake-watch and
  // power-cycle timer before the SSH transport closes, so teardown cannot
  // resurrect connections or leave a probe running against a dead transport.
  return () => {
    p.events.dispose();
    p.wakeWatch.dispose();
    p.powerOps.dispose();
  };
}
