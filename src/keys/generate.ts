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
// ssh2 1.17.0's ed25519 key writer (lib/keygen.js) strips ALL leading zero
// bytes from the DER BitString when converting the public key. When a drawn
// public key's first byte is 0x00 (~1 draw in 256 by construction), a real key
// byte is stripped: the public blob comes back 31 bytes instead of 32 and the
// OpenSSH private structure is malformed, so ssh2's own parseKey rejects it
// ("Malformed OpenSSH private key"). Measured rate: ~0.5% of draws — 14
// malformed in 3000 keys in one run, 15 in 3000 in an independent run (all
// parse-rejections, zero false positives among the clean keys). The rotation
// retry re-draws up to MAX_KEYGEN_ATTEMPTS times instead of failing rotation
// on one bad sample. This MITIGATES the defect; the FIX belongs upstream in
// ssh2's key writer. Do not patch node_modules. No post-retry figure is quoted
// here: any such number is arithmetic on the measured per-attempt rate, not a
// measurement, and the measured rate is what we can defend.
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