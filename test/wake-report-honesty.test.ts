import { describe, it, expect } from 'vitest';
import { unreachableSshNote, wolSummary, type WakeResult } from '../src/transports/netprobe.js';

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

const MAC = 'AA-BB-CC-DD-EE-FF';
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
