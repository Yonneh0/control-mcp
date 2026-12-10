// The C2-4 guard: DllGetClassObject reporting S_OK (0) while leaving the
// out-param null must become a named refusal, not an address-0 decode inside
// wrapCom. Only the DLL-loading seam of msrdpex.ts is mocked — the guard
// itself (registry.ts connect()) runs for real, including the catch that
// folds the message into lastError.
import { describe, it, expect, vi } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import type { SshTransport } from '../src/transports/ssh.js';

vi.mock('../src/transports/msrdpex.js', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/transports/msrdpex.js')>();
  return {
    ...orig,
    loadOle32: () => ({ CoInitializeEx: () => 0, CoUninitialize: () => {} }),
    // S_OK with a zeroed out-param: the exact contract violation the guard names.
    loadMsRdpEx: () => ({ DllGetClassObject: () => 0 }),
    guidBuffer: () => Buffer.alloc(16),
  };
});

import { createPipeline } from '../src/tools/registry.js';

// Nothing here connects anywhere: the address is TEST-NET-3 and the transport
// stub would throw if it were ever touched, which is the point.
const unreachable = (() => {
  throw new Error('unreachable stub touched');
}) as unknown as SshTransport;

describe('RdpSessionManager.connect null-pointer guard', () => {
  it('turns an S_OK-with-null class factory into a named lastError, not a crash', () => {
    const dir = mkdtempSync(join(tmpdir(), 'cm-rdpex-guard-'));
    try {
      const p = createPipeline({} as unknown as McpServer, null, unreachable, {
        hostsPath: join(dir, 'hosts.json'),
      });
      const st = p.rdp.connect({
        name: 'rdpex-guard-test',
        address: '192.0.2.55',
        alternateAddresses: [],
        os: 'windows',
        ssh: { port: 22, user: 'tester' },
      } as never);
      expect(st.connected).toBe(false);
      expect(st.hwnd).toBeNull();
      expect(st.lastError).toContain('DllGetClassObject');
      expect(st.lastError).toContain('null class-factory pointer');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});