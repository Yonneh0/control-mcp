// keys-generate.test.ts — managed keypair generation: the end-to-end shape
// check (parseable ed25519 pair, well-formed wire blob) and the bounded retry
// around ssh2's ed25519 keygen defect. Merged from keys-generate /
// keys-generate-retry; every case title preserved verbatim.
import { describe, it, expect } from 'vitest';
import { utils } from 'ssh2';
import { generateManagedKeyPair, type RawKeygen } from '../src/keys/generate.js';

// Proves the generation path end-to-end without touching the network or disk:
// the produced private key must parse with ssh2's own reader, and the public
// blob must be a well-formed ed25519 wire message. This is the check the
// rotation engine will rely on before a key is ever trusted.
describe('generateManagedKeyPair', () => {
  it('produces a parseable ed25519 pair with a well-formed wire blob', () => {
    const kp = generateManagedKeyPair();

    expect(kp.privatePem.startsWith('-----BEGIN OPENSSH PRIVATE KEY-----')).toBe(true);
    expect(kp.privatePem).toContain('-----END OPENSSH PRIVATE KEY-----');
    expect(kp.publicBody.startsWith('ssh-ed25519 ')).toBe(true);
    expect(kp.pubBlob).toMatch(/^[A-Za-z0-9+/]+={0,2}$/);

    // ssh2's parser is the authority: if it cannot read the private key, the
    // key is not trusted. parseKey is typed `ParsedKey | Error` — an Error
    // return is a failure, not a truthy pass.
    const parsed = utils.parseKey(Buffer.from(kp.privatePem, 'utf8'));
    expect(parsed).toBeInstanceOf(Object);
    expect(parsed).not.toBeInstanceOf(Error);

    // The public body's blob must decode to the standard ed25519 wire frame:
    // length-prefixed "ssh-ed25519" + length-prefixed 32-byte key = 51 bytes.
    const wire = Buffer.from(kp.pubBlob, 'base64');
    expect(wire.length).toBe(51);
    expect(wire.subarray(4, 15).toString('utf8')).toBe('ssh-ed25519');
    expect(wire.readUInt32BE(0)).toBe(11); // length prefix of string("ssh-ed25519")
    expect(wire.readUInt32BE(15)).toBe(32); // length prefix of the 32-byte key

    // The registry blob and the authorized_keys body describe the same key.
    expect(kp.publicBody).toBe(`ssh-ed25519 ${kp.pubBlob}`);
  });

  it('generates distinct keys per call', () => {
    const a = generateManagedKeyPair();
    const b = generateManagedKeyPair();
    expect(a.pubBlob).not.toBe(b.pubBlob);
  });
});

// Deterministic tests for the bounded retry around ssh2's ed25519 keygen
// defect (cycle-4 UNIT C1).
//
// The defect draws malformed keys in ~0.39% of draws (measured: 297 damaged
// in 76,000 pooled across three runs; 1/256 = 0.390625% by construction —
// see the docblock in src/keys/generate.ts), so the retry path CANNOT be
// tested by sampling — a test that "usually passes" proves nothing. Instead a stub
// generator is injected that fails a fixed number of times, exercising the
// exact failure mode the real defect produces: ssh2's parseKey rejecting the
// malformed private key ("generated key did not round-trip through ssh2
// parseKey").

// A private key ssh2's parser cannot read — stands in for the malformed draws
// the upstream defect produces. The public token is irrelevant: the round-trip
// check fails on the private side first, exactly as in the field failures.
const GARBAGE: { private: string; public: string } = {
  private: '-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-real-key\n-----END OPENSSH PRIVATE KEY-----\n',
  public: 'ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAAB',
};

describe('generateManagedKeyPair bounded retry', () => {
  it('succeeds after transient malformed draws and reports the attempt count', () => {
    // A verified-good pair to hand back once the stub stops failing.
    const valid = generateManagedKeyPair();
    expect(valid.attempts).toBeGreaterThanOrEqual(1);
    expect(valid.attempts).toBeLessThanOrEqual(3);

    // Scenario A: one bad draw, then good.
    let calls = 0;
    const onceBad: RawKeygen = () => {
      calls++;
      return calls < 2 ? GARBAGE : { private: valid.privatePem, public: valid.publicBody };
    };
    const a = generateManagedKeyPair(onceBad);
    expect(calls).toBe(2);
    expect(a.attempts).toBe(2);
    expect(a.pubBlob).toBe(valid.pubBlob);

    // Scenario B: two bad draws, then good.
    calls = 0;
    const twiceBad: RawKeygen = () => {
      calls++;
      return calls < 3 ? GARBAGE : { private: valid.privatePem, public: valid.publicBody };
    };
    const b = generateManagedKeyPair(twiceBad);
    expect(calls).toBe(3);
    expect(b.attempts).toBe(3);
    expect(b.privatePem).toBe(valid.privatePem);
  });

  it('always-failing generator exhausts the bound (3) and throws the existing honest round-trip error', () => {
    let calls = 0;
    const alwaysBad: RawKeygen = () => {
      calls++;
      return GARBAGE;
    };
    // The honest existing error must survive: it names the round-trip failure.
    expect(() => generateManagedKeyPair(alwaysBad)).toThrow(/round-trip through ssh2 parseKey/);
    // Bounded: exactly MAX_KEYGEN_ATTEMPTS draws, no infinite loop, no fourth attempt.
    expect(calls).toBe(3);
  });

  // Anti-hidden-retry pin (e957ab4 family): the retry budget must be spent ONLY
  // on failed draws. A regression that burns an extra draw on the happy path
  // (re-drawing "to verify", regenerating after a good result) would still pass
  // every failure-scenario test above while silently halving the effective
  // budget. The happy path must cost exactly one draw.
  it('a first-draw success costs exactly one draw (no hidden retry on the happy path)', () => {
    const valid = generateManagedKeyPair();
    let calls = 0;
    const good: RawKeygen = () => {
      calls++;
      return { private: valid.privatePem, public: valid.publicBody };
    };
    const r = generateManagedKeyPair(good);
    expect(calls).toBe(1);
    expect(r.attempts).toBe(1);
    expect(r.pubBlob).toBe(valid.pubBlob);
  });

  it('a truncated public blob is refused by the ssh2-independent shape check', () => {
    // A valid private side with a 50-byte public blob: parseKey passes the
    // private check, so only the explicit 51-byte shape check can catch this —
    // the self-consistently truncated draws the upstream defect produces.
    const valid = generateManagedKeyPair();
    const full = Buffer.from(valid.pubBlob, 'base64');
    expect(full.length).toBe(51); // pins the layout fact the check encodes
    const truncated = full.subarray(0, 50).toString('base64');
    const badPublic: RawKeygen = () => ({ private: valid.privatePem, public: `ssh-ed25519 ${truncated}` });
    expect(() => generateManagedKeyPair(badPublic)).toThrow(/51-byte ssh-ed25519 shape/);
  });
});
