// keyPurgeResult honesty: `performed` must match reality. The partial branch
// used to claim performed: true unconditionally - even when every entry
// failed and the text said "done: none". Zero completed purges is a no-op
// that happened, not work that happened.
import { describe, it, expect } from 'vitest';
import { keyPurgeResult } from '../src/tools/registry.js';
import type { PurgeOutcome } from '../src/keys/purge.js';

const partial = (entries: Array<{ file: string; result: string; phase?: string; detail?: string }>): PurgeOutcome =>
  ({ status: 'partial', entries } as unknown as PurgeOutcome);

describe('keyPurgeResult performed flag', () => {
  it('partial with zero completed purges reports performed: false', () => {
    const r = keyPurgeResult('host1', partial([
      { file: 'k001.ed25519', result: 'failed', phase: 'remote', detail: 'refusing to purge the active key' },
    ]));
    expect((r.structuredContent as { performed: boolean }).performed).toBe(false);
    const text = (r.content[0] as { text: string }).text;
    expect(text).toContain('done: none');
    expect(text).toContain('refusing to purge the active key');
  });

  it('partial with at least one completed purge reports performed: true', () => {
    const r = keyPurgeResult('host1', partial([
      { file: 'k001.ed25519', result: 'purged' },
      { file: 'k002.ed25519', result: 'failed', phase: 'remote', detail: 'no such file' },
    ]));
    expect((r.structuredContent as { performed: boolean }).performed).toBe(true);
  });

  it('full purge reports performed: true', () => {
    const r = keyPurgeResult('host1', {
      status: 'purged',
      entries: [{ file: 'k001.ed25519', result: 'purged' }],
    } as unknown as PurgeOutcome);
    expect((r.structuredContent as { performed: boolean }).performed).toBe(true);
  });
});