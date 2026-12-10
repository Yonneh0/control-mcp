// Key generation for control-mcp-managed rotation (T8c step 1).
//
// Uses the bundled ssh2's generateKeyPairSync when present (the lead's first
// choice); the output is verified to round-trip through ssh2's own parser
// BEFORE any caller trusts it — proven, not assumed. If ssh2 ever ships
// without it, this throws loudly rather than silently falling back: the
// OpenSSH-format writer fallback would be untested dead weight.
// NOTE on the import shape: ssh2 is CommonJS, and its `utils` export is a
// nested object literal (`utils: { parseKey, ...require('./keygen.js') }`)
// that Node's CJS named-export lexer cannot detect statically — `import { utils }
// from 'ssh2'` type-checks but throws at runtime under plain Node ESM ("does not
// provide an export named 'utils'"). Vitest masks this (its loader rewrites CJS),
// so only the BUILT server smoke proves it. Default import + destructure is the
// interop-safe shape here (esModuleInterop is on).
//
// BOUNDED RETRY — mitigation of a measured upstream ssh2 defect, not a fix.
// Root cause (traced in the asn1/ssh2 sources): asn1@0.2.6's BER reader
// (lib/ber/reader.js:160-188) returns a BIT STRING value verbatim — no
// BitString handling — so ssh2's ed25519 key writer sees an ed25519 SPKI
// (03 21 00 <32 bytes>; the 00 is the DER "number of unused bits" octet,
// always 00 for ed25519) as a 33-byte buffer, and lib/keygen.js:291-297
// skips that octet with a crude unbounded leading-zero scan. The scan is
// innocent unless the first key byte is 0x00 (~1 in 256 by construction);
// then a real key byte goes with the octet — a 31-byte public blob, or 30
// for a 00 00 start, 29 for 00 00 00 (~1 in 16.7M, not observed) — and the
// OpenSSH private structure is malformed, so ssh2's own parseKey rejects it
// ("Malformed OpenSSH private key"). Measured over 70,000 draws, bucketed
// by the actual key-byte length in the emitted public blob: 69,732 clean
// 32-byte keys, 267 damaged 31-byte keys, 1 damaged 30-byte key; pooled
// with two earlier runs, 297 damaged in 76,000 draws = 0.3908%, against
// 1/256 = 0.390625% — the trigger is exactly "first key byte is zero". The
// scan has no count limit and no next-byte guard, so the damage is fully
// determined by the key's first byte. Two measured facts shape the
// mitigation: declared == actual length in every damaged case, so a damaged
// key is a self-consistent truncated key, not a detectable length mismatch
// — nothing downstream can repair it, only draw again; and zero false
// positives among the 69,732 full-length keys, so the round-trip assertion
// fires on this and nothing else. The rotation retry re-draws up to
// MAX_KEYGEN_ATTEMPTS times instead of failing rotation on one bad sample;
// with the bound at 3, three consecutive damaged draws would be ~1 in 17M
// rotations — arithmetic on the measured rate, not a measurement, and no
// other post-retry figure is quoted for the same reason. This MITIGATES the
// defect; the FIX belongs upstream in ssh2's key writer — a one-liner,
// `pubBin = pubBin.slice(1)`, dropping the unused-bits octet unconditionally
// instead of scanning for zeros. UPSTREAM: known and open as of 2026-12-10
// (master checked that day — lib/keygen.js still carries the strip loop on
// both the ed25519 and ec branches, so an upgrade will not fix this until the
// fix PR ships): mscdex/ssh2#1390 (original report, opened 2024-05-22),
// #1513 (names the over-strip in keygen.js), #1514 (links the unmerged fix
// PR #1515, "keygen: fix over-stripping of ED25519 public key bytes", and
// documents why the EC branch is unaffected — the byte after a leading 0x00
// is always the 0x04 uncompressed-point marker), and #1537 (fullest write-up:
// 74/20000 = 0.37%, damaged blobs 50 bytes not 51). Check whether a release
// has merged #1515 before assuming the retry is still needed. Do not patch
// node_modules.
import ssh2 from 'ssh2';

const { utils } = ssh2;

export interface GeneratedKeyPair {
  /** OpenSSH-format private key PEM (-----BEGIN OPENSSH PRIVATE KEY-----). */
  privatePem: string;
  /** authorized_keys-style public line body: "<type> <base64-blob>". */
  publicBody: string;
  /** The base64 wire blob alone (registry pubBlob / authorized_keys column 2). */
  pubBlob: string;
  /** How many generate+verify attempts this pair took (1 = clean first draw). */
  attempts: number;
}

/** Raw pair shape returned by ssh2's generateKeyPairSync. */
type RawKeyPair = { private: string; public: string };
/** Injectable generator seam: tests stub this to exercise the retry bound
 *  deterministically (the real defect rate is too low to test by sampling). */
export type RawKeygen = (type: string) => RawKeyPair;

const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

/** Hard ceiling on generate+verify attempts per key (see the retry note above). */
const MAX_KEYGEN_ATTEMPTS = 3;

/** The real generator, with the existing loud refusal if ssh2 lacks it. This
 *  check is about the ssh2 module's shape, not per-draw randomness, so it is
 *  evaluated once — a missing generator is never retried. */
function ssh2Keygen(): RawKeygen {
  const gen = (utils as unknown as { generateKeyPairSync?: (t: string) => RawKeyPair })
    .generateKeyPairSync;
  if (typeof gen !== 'function') {
    throw new Error(
      'the bundled ssh2 does not expose utils.generateKeyPairSync; key rotation is unavailable (refusing to guess a key format)',
    );
  }
  return (t) => gen(t);
}

/** Verify one raw draw and shape it for callers. Every throw below is the
 *  pre-existing honest error text — unchanged, so the retry only ever changes
 *  HOW MANY times a bad draw is rejected, never WHAT rejection sounds like. */
function buildPair(kp: RawKeyPair): { privatePem: string; publicBody: string; pubBlob: string } {
  if (typeof kp?.private !== 'string' || typeof kp?.public !== 'string') {
    throw new Error('ssh2 generateKeyPairSync returned an unexpected shape');
  }
  // Prove the private key parses with ssh2's own reader before trusting it.
  // parseKey is typed `ParsedKey | Error`: it may report failure instead of
  // throwing, so both outcomes are checked here. This is the check the
  // upstream ed25519 defect trips (31-byte blob → malformed private struct).
  const parsed = utils.parseKey(kp.private);
  if (parsed instanceof Error || parsed.type !== 'ssh-ed25519') {
    throw new Error(
      `generated key did not round-trip through ssh2 parseKey (got ${parsed instanceof Error ? `error: ${parsed.message}` : 'nothing parsable'})`,
    );
  }
  const tokens = kp.public.trim().split(/\s+/);
  if (tokens.length < 2 || tokens[0] !== 'ssh-ed25519' || !B64_RE.test(tokens[1])) {
    throw new Error('generated public key is not a well-formed ssh-ed25519 line');
  }
  // Shape check that does not depend on ssh2's strictness: the damaged draws
  // measured (297 in 76,000) are self-consistently truncated — declared length
  // equals actual — so parseKey's refusal is not a trustworthy guard alone.
  // OpenSSH wire layout: 4 (type-string length) + 11 ("ssh-ed25519") + 4 (key
  // length, declared at offset 15) + 32 (key) = 51 bytes. Length is checked
  // first so the offset read can never run out of bounds.
  const blob = Buffer.from(tokens[1], 'base64');
  const declaredKeyLen = blob.length >= 19 ? blob.readUInt32BE(15) : -1;
  if (blob.length !== 51 || declaredKeyLen !== 32) {
    throw new Error(
      `generated public key blob is not the expected 51-byte ssh-ed25519 shape (got ${blob.length} bytes, declared key length ${declaredKeyLen === -1 ? 'unreadable' : declaredKeyLen})`,
    );
  }
  return { privatePem: kp.private, publicBody: `${tokens[0]} ${tokens[1]}`, pubBlob: tokens[1] };
}

export function generateManagedKeyPair(keygen: RawKeygen = ssh2Keygen()): GeneratedKeyPair {
  let lastError: unknown;
  for (let attempt = 1; attempt <= MAX_KEYGEN_ATTEMPTS; attempt++) {
    try {
      return { ...buildPair(keygen('ed25519')), attempts: attempt };
    } catch (e) {
      lastError = e;
    }
  }
  // Bound reached: rethrow the last honest error verbatim (e.g. the round-trip
  // failure naming the parse rejection). No wrapping, no infinite loop.
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}