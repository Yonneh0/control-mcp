// win-tools-characterization.test.ts — registry-level characterization of the
// four Windows admin tools the consolidation absorbs (win_firewall,
// win_defender, win_update, win_service). Their only coverage before this file
// was transport-level (test/windows.test.ts builds/parses commands), so a
// merge that flattens a payload field or normalizes an honesty distinction
// away would stay green. Same model as test/netprobe.test.ts and
// test/file-tools-characterization.test.ts: shapes and payloads pinned
// verbatim. Stubbed ssh (decodes the -EncodedCommand script and answers per it),
// real registerTools, real host store (temp path).
//
// Written against the PRE-MERGE tool names first and observed green there
// (24/24 at e97c15d, clean tree); the calls below were then adapted to the
// merged dispatch (win_security / win_maintenance with args.action) while
// every payload assertion stayed verbatim. The action renames are the merge's
// admitted breaking changes — the 4-way `status` collision forces
// status_firewall / status_defender / status_update / status_service; every
// other action name and every structuredContent key is unchanged. Result-text
// prefixes name the merged tool where they named the absorbed one.
//
// The four honesty artifacts this file exists to pin (lead-verified):
//   1. win_update triggers report {invoked: true, verified: false} — usoclient
//      is asynchronous; a merged tool reporting these as verified successes
//      would fabricate a result.
//   2. win_service restart claims NO match: its payload carries `actual` but
//      no `desired`/`matched` keys. A merged shape that always includes
//      `matched` would start claiming a check restart does not perform.
//   3. win_defender realtime_set's `matched` is tri-state: null (nothing was
//      read back) !== false (read back, did not match). Coercing null -> false
//      tells the operator protection is off when the state is unknown.
//   4. win_firewall remove_rule with a zero exit but the rule still present is
//      REMOTE_ERROR (STILL_PRESENT), never success-shaped; `removed: true` is
//      the verified-absent claim.
// win_events_query stays atomic and is deliberately NOT characterized here —
// the merge cannot touch it.
import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { registerTools } from '../src/tools/registry.js';
import { SshTransport, type ExecResult } from '../src/transports/ssh.js';

interface Captured {
  description: string;
  cb: (args: Record<string, unknown>) => Promise<{
    content?: { type: string; text?: string }[];
    structuredContent?: Record<string, unknown>;
    isError?: boolean;
  }>;
}

let dir: string;
let prevHostsPath: string | undefined;
let dispose: (() => void) | undefined;
let tools: Map<string, Captured>;
let respond: (script: string) => Promise<ExecResult>;
const seenScripts: string[] = [];

const text = (r: { content?: { type: string; text?: string }[] }): string =>
  r.content?.map((c) => c.text ?? '').join('\n') ?? '';
const sc = (r: { structuredContent?: Record<string, unknown> }): Record<string, unknown> =>
  r.structuredContent ?? {};

const result = (over: Partial<ExecResult> = {}): ExecResult => ({
  stdout: '',
  stderr: '',
  code: 0,
  signal: null,
  truncated: false,
  timedOut: false,
  durationMs: 1,
  ...over,
});

// The remote "session": whoami /groups answering the High mandatory label so
// privilege strings are deterministic ('elevated-high-integrity'), everything
// else empty-success unless a test overrides `respond`.
const PRIV_HIGH = 'GROUP INFORMATION\n\nS-1-16-12288 High mandatory label\n';
const defaultRespond = async (script: string): Promise<ExecResult> =>
  script.includes('whoami /groups') ? result({ stdout: PRIV_HIGH }) : result();

beforeEach(async () => {
  dir = mkdtempSync(join(tmpdir(), 'ctl-winchar-'));
  prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
  process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
  tools = new Map();
  seenScripts.length = 0;
  respond = defaultRespond;
  const fakeServer = {
    registerTool: (name: string, def: { description: string }, cb: Captured['cb']) => {
      tools.set(name, { description: def.description, cb });
    },
  };
  const sshStub = {
    exec: async (_h: unknown, _addr: string, cmd: string) => {
      const m = /-EncodedCommand\s+([A-Za-z0-9+/=]+)/.exec(cmd);
      const script = m ? Buffer.from(m[1], 'base64').toString('utf16le') : cmd;
      seenScripts.push(script);
      return respond(script);
    },
  } as unknown as SshTransport;
  dispose = registerTools(fakeServer as unknown as McpServer, null, sshStub);
  await tools.get('host_remember')!.cb({ name: 'winbox', address: '192.0.2.77', os: 'windows' });
  await tools.get('host_remember')!.cb({ name: 'linbox', address: '192.0.2.78', os: 'linux' });
});

afterEach(() => {
  dispose?.();
  if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
  else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
  rmSync(dir, { recursive: true, force: true });
});

describe('win_firewall characterization', () => {
  it('status reports the measured profiles verbatim', async () => {
    respond = async (script) =>
      script.includes('DefaultInboundAction')
        ? result({ stdout: '[{"Name":"Domain","Enabled":true,"DefaultInboundAction":"Block"},{"Name":"Private","Enabled":false}]' })
        : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'status_firewall', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      profiles: [
        { Name: 'Domain', Enabled: true, DefaultInboundAction: 'Block' },
        { Name: 'Private', Enabled: false },
      ],
    });
    expect(text(r)).toContain('win_security status_firewall winbox: ');
  });

  it('set_profile reports the measured read-back with privilege', async () => {
    respond = async (script) =>
      script.includes('Set-NetFirewallProfile')
        ? result({ stdout: '[{"Name":"Private","Enabled":false}]' })
        : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'set_profile', host: 'winbox', name: 'Private', enabled: false } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      action: 'set_profile',
      privilege: 'elevated-high-integrity',
      result: [{ Name: 'Private', Enabled: false }],
      readBack: '[{"Name":"Private","Enabled":false}]',
    });
    expect(text(r)).toContain('read-back: [{"Name":"Private","Enabled":false}]');
  });

  it('add_allow_rule reports the read-back rule', async () => {
    respond = async (script) =>
      script.includes('New-NetFirewallRule')
        ? result({ stdout: '[{"DisplayName":"allow-8443","Enabled":true,"Direction":"Inbound","Action":"Allow"}]' })
        : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'add_allow_rule', host: 'winbox', ruleName: 'allow-8443', port: 8443 } });
    expect(r.isError).toBeUndefined();
    expect(sc(r).action).toBe('add_allow_rule');
    expect(sc(r).result).toEqual([{ DisplayName: 'allow-8443', Enabled: true, Direction: 'Inbound', Action: 'Allow' }]);
  });

  it('remove_rule with the rule still present is REMOTE_ERROR, not success', async () => {
    respond = async (script) =>
      script.includes('Remove-NetFirewallRule') ? result({ stdout: 'STILL_PRESENT' }) : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'remove_rule', host: 'winbox', ruleName: 'old-rule' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('REMOTE_ERROR');
    expect(sc(r).detail).toEqual({
      host: 'winbox',
      action: 'remove_rule',
      removed: false,
      privilege: 'elevated-high-integrity',
    });
    expect(text(r)).toContain('still present after Remove-NetFirewallRule');
  });

  it('remove_rule verified absent is a success, not a silent one', async () => {
    respond = async (script) =>
      script.includes('Remove-NetFirewallRule') ? result({ stdout: 'REMOVED' }) : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'remove_rule', host: 'winbox', ruleName: 'old-rule' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      action: 'remove_rule',
      removed: true,
      privilege: 'elevated-high-integrity',
    });
    expect(text(r)).toContain('removed (verified absent)');
  });

  it('missing per-action arguments refuse with BAD_ARGS before any remote call', async () => {
    const a = await tools.get('win_security')!.cb({ args: { action: 'set_profile', host: 'winbox' } });
    expect(sc(a).code).toBe('BAD_ARGS');
    expect(text(a)).toContain('set_profile needs name and enabled');
    const b = await tools.get('win_security')!.cb({ args: { action: 'add_allow_rule', host: 'winbox', ruleName: 'x' } });
    expect(sc(b).code).toBe('BAD_ARGS');
    expect(text(b)).toContain('add_allow_rule needs ruleName and port');
    const c = await tools.get('win_security')!.cb({ args: { action: 'remove_rule', host: 'winbox' } });
    expect(sc(c).code).toBe('BAD_ARGS');
    expect(text(c)).toContain('remove_rule needs ruleName');
    expect(seenScripts, 'argument refusals must not reach the host').toHaveLength(0);
  });
});

describe('win_defender characterization', () => {
  it('status reports the snapshot verbatim', async () => {
    respond = async (script) =>
      script.includes('DisableRealtimeMonitoring')
        ? result({ stdout: '{"RealTimeProtectionEnabled":true,"AVSignatureVersion":"1.401.23.0","QuickScanOverdue":false}' })
        : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'status_defender', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      status: { RealTimeProtectionEnabled: true, AVSignatureVersion: '1.401.23.0', QuickScanOverdue: false },
    });
  });

  it('realtime_set with a contradicting read-back says DID NOT MATCH', async () => {
    respond = async (script) =>
      script.includes('Set-MpPreference') ? result({ stdout: 'True' }) : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'realtime_set', host: 'winbox', on: false } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ desired: false, actual: true, matched: false, readBack: 'True' });
    expect(text(r)).toContain('(DID NOT MATCH)');
  });

  it('realtime_set with an EMPTY read-back is matched:null — never coerced to false', async () => {
    respond = async (script) =>
      script.includes('Set-MpPreference') ? result({ stdout: '' }) : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'realtime_set', host: 'winbox', on: true } });
    expect(r.isError).toBeUndefined();
    expect(sc(r).actual).toBeNull();
    expect(sc(r).matched).toBeNull(); // null = nothing was read; false would claim "read and did not match"
    expect(text(r)).toContain('the protection state is NOT verified');
  });

  it('realtime_set with a non-boolean read-back is matched:null too', async () => {
    respond = async (script) =>
      script.includes('Set-MpPreference') ? result({ stdout: 'maybe' }) : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'realtime_set', host: 'winbox', on: false } });
    expect(sc(r).actual).toBeNull();
    expect(sc(r).matched).toBeNull();
  });

  it('realtime_set without on refuses rather than guessing a direction', async () => {
    const r = await tools.get('win_security')!.cb({ args: { action: 'realtime_set', host: 'winbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(text(r)).toContain('refusing to guess');
    expect(seenScripts, 'the refusal must precede any remote call').toHaveLength(0);
  });

  it('signature_update reports the measured version', async () => {
    respond = async (script) =>
      script.includes('Update-MpSignature') ? result({ stdout: '1.401.23.0' }) : defaultRespond(script);
    const r = await tools.get('win_security')!.cb({ args: { action: 'signature_update', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'signature_update', signatureVersion: '1.401.23.0' });
    expect(text(r)).toContain('new AV signature: 1.401.23.0');
  });
});

describe('win_update characterization', () => {
  it('status reports pending count, usoclient availability, and titles', async () => {
    respond = async (script) =>
      script.includes('Microsoft.Update.Session')
        ? result({ stdout: '{"PendingCount":2,"Usoclient":true,"Top":["KB1","KB2"]}' })
        : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'status_update', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({ host: 'winbox', pendingCount: 2, usoclient: true, top: ['KB1', 'KB2'] });
    expect(text(r)).toContain('2 pending update(s); usoclient=true');
  });

  it('status surfaces a COM failure as REMOTE_ERROR with the usoclient fact', async () => {
    respond = async (script) =>
      script.includes('Microsoft.Update.Session')
        ? result({ stdout: '{"error":"COM boom","Usoclient":true}' })
        : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'status_update', host: 'winbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('REMOTE_ERROR');
    expect(text(r)).toContain('win_maintenance status_update: COM boom');
    expect(sc(r).detail).toMatchObject({ usoclient: true });
  });

  it('a trigger reports invocation WITHOUT verification (usoclient is asynchronous)', async () => {
    respond = async (script) =>
      script.includes('usoclient StartScan') ? result({ stdout: 'USO_EXIT=0\n' }) : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'scan', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'scan', usoclientExit: '0', invoked: true, verified: false });
    expect(sc(r).verified).toBe(false); // artifact 1: never a verified success
    expect(text(r)).toContain('NOT verified');
    expect(text(r)).toContain('confirm with win_maintenance status_update');
  });

  it('a trigger without a completion marker is unconfirmed, not success', async () => {
    respond = async (script) =>
      script.includes('usoclient StartDownload') ? result({ stdout: 'some unrelated output' }) : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'download', host: 'winbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('REMOTE_ERROR');
    expect(text(r)).toContain('no completion marker');
    expect(text(r)).toContain('trigger is unconfirmed');
  });
});

describe('win_service characterization', () => {
  it('status reports the count breakdown and the single-service detail line', async () => {
    respond = async (script) =>
      script.includes('Select-Object Name,DisplayName')
        ? result({ stdout: '[{"Name":"W32Time","DisplayName":"Windows Time","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'status_service', host: 'winbox' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toEqual({
      host: 'winbox',
      action: 'status_service',
      count: 1,
      services: [{ Name: 'W32Time', DisplayName: 'Windows Time', Status: 'Running', StartType: 'Auto' }],
    });
    expect(text(r)).toContain('1 service(s) — running=1 stopped=0');
    expect(text(r)).toContain('W32Time "Windows Time" — Running (StartType=Auto)');
  });

  it('start confirms only on a matching read-back', async () => {
    respond = async (script) =>
      script.includes('Start-Service -InputObject')
        ? result({ stdout: '[{"Name":"lanrelaysvc","DisplayName":"LAN Relay","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'start', host: 'winbox', service: 'lanrelaysvc' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'start', service: 'lanrelaysvc', desired: 'Running', actual: 'Running', matched: true });
    expect(text(r)).toContain('(confirmed)');
  });

  it('stop with a mismatching read-back says DID NOT MATCH', async () => {
    respond = async (script) =>
      script.includes('Stop-Service -InputObject')
        ? result({ stdout: '[{"Name":"lanrelaysvc","DisplayName":"LAN Relay","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'stop', host: 'winbox', service: 'lanrelaysvc' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'stop', desired: 'Stopped', actual: 'Running', matched: false });
    expect(text(r)).toContain('(DID NOT MATCH — verify)');
  });

  it('restart claims NO match: no desired, no matched keys (artifact 2)', async () => {
    respond = async (script) =>
      script.includes('Restart-Service -InputObject')
        ? result({ stdout: '[{"Name":"lanrelaysvc","DisplayName":"LAN Relay","Status":"Running","StartType":"Auto"}]' })
        : defaultRespond(script);
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'restart', host: 'winbox', service: 'lanrelaysvc' } });
    expect(r.isError).toBeUndefined();
    expect(sc(r)).toMatchObject({ action: 'restart', service: 'lanrelaysvc', actual: 'Running' });
    expect(sc(r)).not.toHaveProperty('desired');
    expect(sc(r)).not.toHaveProperty('matched');
    expect(text(r)).toContain('no match is claimed for restart');
  });

  it('any operation on any of the five control-path services is refused BEFORE anything runs — per service, not per verb', async () => {
    // Ruling (b): the refusal stays and the docs were corrected to match it —
    // a control-path service is refused outright, start included. Pinned across
    // all five SELF_SEVER_SERVICES names and all three mutating verbs. (The
    // pre-merge docs claimed start was allowed; that claim is what was wrong.)
    for (const service of ['sshd', 'ssh-agent', 'termservice', 'terminalservices', 'winrm']) {
      seenScripts.length = 0;
      for (const action of ['start', 'stop', 'restart'] as const) {
        const r = await tools.get('win_maintenance')!.cb({ args: { action, host: 'winbox', service } });
        expect(r.isError).toBe(true);
        expect(sc(r).code).toBe('TRANSPORT_SEVERED_RISK');
        expect(text(r)).toContain(`refuses to ${action} "${service}"`);
      }
      expect(seenScripts, 'the refusal must precede every remote call, probe included').toHaveLength(0);
    }
  });

  it('start/stop/restart without a service name refuse with BAD_ARGS', async () => {
    const r = await tools.get('win_maintenance')!.cb({ args: { action: 'stop', host: 'winbox' } });
    expect(sc(r).code).toBe('BAD_ARGS');
    expect(text(r)).toContain('needs a service name');
    expect(seenScripts).toHaveLength(0);
  });
});

describe('windows-only gate', () => {
  it('refuses a non-Windows host with CAPABILITY_UNAVAILABLE before any call', async () => {
    const r = await tools.get('win_security')!.cb({ args: { action: 'status_firewall', host: 'linbox' } });
    expect(r.isError).toBe(true);
    expect(sc(r).code).toBe('CAPABILITY_UNAVAILABLE');
    expect(text(r)).toContain('is linux');
    expect(seenScripts).toHaveLength(0);
  });
});