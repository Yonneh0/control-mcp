// Ratchet for the #3 adjudication (cycle-8, option B): the honesty contract's
// hint guarantee covers toolError-built refusals; SDK-level schema violations
// surface as JSON-RPC InvalidParams and are OUT of that guarantee by design
// (see AGENTS.md / README "Honesty model"). The only way that boundary silently
// erodes is re-registering tools with a permissive schema ("just add a
// pre-parse"), which would trade the exact per-tool listings - how agents learn
// to call every tool - for hint coverage on arguments that were already
// invalid. This test pins the registration shape so that re-landing cannot
// happen quietly: every tool with arguments must register a raw shape whose
// top-level properties are non-empty and zod-typed. Expectations are derived
// from the live registry, never a hardcoded tool count.
import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { registerTools } from '../src/tools/registry.js';
import type { SshTransport } from '../src/transports/ssh.js';

type Server = Parameters<typeof registerTools>[0];

describe('tool schema registration exactness (#3 ratchet)', () => {
  let dir: string;
  let prevHostsPath: string | undefined;
  let dispose: (() => void) | undefined;
  const tools = new Map<string, { description: string; inputSchema: unknown }>();

  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), 'ctl-schema-'));
    prevHostsPath = process.env.CONTROL_MCP_HOSTS_PATH;
    process.env.CONTROL_MCP_HOSTS_PATH = join(dir, 'hosts.json');
    const fakeServer = {
      registerTool: (
        name: string,
        meta: { description: string; inputSchema?: unknown },
        _cb: unknown,
      ) => {
        tools.set(name, { description: meta.description, inputSchema: meta.inputSchema });
      },
    };
    const sshStub = {
      exec: async () => {
        throw new Error('stub ssh must not be called by this test');
      },
    } as unknown as SshTransport;
    dispose = registerTools(fakeServer as unknown as Server, null, sshStub);
  });

  afterAll(() => {
    dispose?.();
    if (prevHostsPath === undefined) delete process.env.CONTROL_MCP_HOSTS_PATH;
    else process.env.CONTROL_MCP_HOSTS_PATH = prevHostsPath;
    rmSync(dir, { recursive: true, force: true });
  });

  it('registers a non-empty tool surface (nonzero guard: an emptied registry fails loudly)', () => {
    expect(tools.size).toBeGreaterThan(0);
  });

  it('every tool with arguments registers a concrete raw shape, never a permissive schema', () => {
    let withArgs = 0;
    for (const [name, t] of tools) {
      if (t.inputSchema === undefined) continue; // noArgs tools: SDK skips validation entirely
      withArgs++;
      // A permissive registration would arrive as a zod TYPE (e.g. z.record /
      // z.looseObject({})) or as an empty object: the fingerprint of the
      // declined option A is exactly "a schema that accepts anything".
      const schema = t.inputSchema as Record<string, unknown>;
      expect(typeof schema, `${name}: inputSchema must be a raw shape object`).toBe('object');
      expect(
        typeof (schema as { safeParse?: unknown }).safeParse,
        `${name}: inputSchema must not be a zod type (safeParse present) - permissive registration`,
      ).not.toBe('function');
      const keys = Object.keys(schema);
      expect(keys.length, `${name}: empty top-level shape is the permissive fingerprint`).toBeGreaterThan(0);
      for (const k of keys) {
        const field = schema[k] as { safeParse?: unknown } | undefined;
        expect(
          field !== undefined && typeof field.safeParse === 'function',
          `${name}.${k}: field must be a zod schema`,
        ).toBe(true);
      }
    }
    expect(
      withArgs,
      'at least one tool must carry a concrete schema, or this ratchet is vacuous',
    ).toBeGreaterThan(0);
  });
});