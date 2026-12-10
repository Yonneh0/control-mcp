import { describe, it, expect } from 'vitest';
import { utils } from 'ssh2';
import { generateManagedKeyPair } from '../src/keys/generate.js';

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