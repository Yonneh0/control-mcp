// SSH-1: bounded opens. The client-death guards inside exec() only attach
// from INSIDE the open callback, so a half-dead pooled client (TCP up, channel
// open never acked — wedged sshd, post-establishment NAT blackhole) would
// otherwise hang the caller forever. openChannel bounds that window with an
// outer deadline and its own death guards, classifying every exit as a
// PRE-SPAWN transport failure — never a mid-command connection loss. Driven
// with fake EventEmitter clients: no socket, no live host, deterministic (the
// deadline paths inject short timeouts).
import { describe, it, expect } from 'vitest';
import { EventEmitter } from 'node:events';
import type { Client } from 'ssh2';
import { openChannel } from '../src/transports/ssh.js';
import { ControlError } from '../src/errors.js';

class FakeClient extends EventEmitter {
  destroyed = 0;
  destroy(): void {
    this.destroyed++;
  }
}

const fake = (): FakeClient => new FakeClient();
const asClient = (f: FakeClient): Client => f as unknown as Client;

describe('openChannel (SSH-1 bounded opens)', () => {
  it('resolves when the open callback fires, and removes its own listeners', () => {
    const f = fake();
    const seen: Array<[Error | null, unknown]> = [];
    openChannel(asClient(f), (cb) => cb(null, 'CHANNEL'), (err, val) => seen.push([err, val]));
    expect(seen).toEqual([[null, 'CHANNEL']]);
    expect(f.listenerCount('error')).toBe(0);
    expect(f.listenerCount('close')).toBe(0);
    expect(f.destroyed).toBe(0);
  });

  it('deadline expiry settles as TIMEOUT with a pre-spawn message, destroys the client, detaches', async () => {
    const f = fake();
    let seen: [Error | null, unknown] | undefined;
    openChannel<string>(asClient(f), () => { /* blackhole: never acks */ }, (err, val) => {
      seen = [err, val];
    }, 25);
    await new Promise((r) => setTimeout(r, 100));
    expect(seen).toBeDefined();
    const err = seen?.[0];
    expect(err).toBeInstanceOf(ControlError);
    expect((err as ControlError).code).toBe('TIMEOUT');
    expect((err as ControlError).message).toContain('No remote process was started');
    expect((err as ControlError).message).toContain('pre-spawn');
    expect((err as ControlError).hint).toBeTruthy();
    expect(f.destroyed).toBe(1);
    expect(f.listenerCount('error')).toBe(0);
    expect(f.listenerCount('close')).toBe(0);
  });

  it('client error during the open window settles once as HOST_UNREACHABLE; a late ack cannot settle twice', () => {
    const f = fake();
    const errs: Array<Error | null> = [];
    let ack: ((err: Error | null, val: string) => void) | undefined;
    openChannel<string>(asClient(f), (cb) => {
      ack = cb;
    }, (err) => {
      errs.push(err);
    });
    f.emit('error', new Error('socket reset'));
    expect(errs).toHaveLength(1);
    expect(errs[0]).toBeInstanceOf(ControlError);
    expect((errs[0] as ControlError).code).toBe('HOST_UNREACHABLE');
    expect((errs[0] as ControlError).message).toContain('pre-spawn');
    ack?.(null, 'too late');
    expect(errs).toHaveLength(1);
    expect(f.listenerCount('error')).toBe(0);
  });

  it('client close during the open window settles as HOST_UNREACHABLE (pre-spawn)', () => {
    const f = fake();
    const errs: Array<Error | null> = [];
    openChannel<string>(asClient(f), () => { /* never acks */ }, (err) => {
      errs.push(err);
    });
    f.emit('close');
    expect(errs).toHaveLength(1);
    expect(errs[0]).toBeInstanceOf(ControlError);
    expect((errs[0] as ControlError).code).toBe('HOST_UNREACHABLE');
    expect((errs[0] as ControlError).message).toContain('pre-spawn');
  });

  it('an error from the open callback itself is mapped and settles once (deadline cannot re-fire)', async () => {
    const f = fake();
    const errs: Array<Error | null> = [];
    let ack: ((err: Error | null, val: string) => void) | undefined;
    openChannel<string>(asClient(f), (cb) => {
      ack = cb;
    }, (err) => {
      errs.push(err);
    }, 30);
    ack?.(new Error('channel open failed'), undefined as never);
    expect(errs).toHaveLength(1);
    expect(errs[0]).toBeInstanceOf(ControlError); // mapAuthError contract
    await new Promise((r) => setTimeout(r, 60)); // past the 30ms deadline
    expect(errs).toHaveLength(1); // settled once; the deadline path is suppressed
  });
});