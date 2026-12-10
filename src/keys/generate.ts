// Key generation for control-mcp-managed rotation (T8c step 1).
//
// Uses the bundled ssh2's generateKeyPairSync when present (the lead's first
// choice); the output is verified to round-trip through ssh2's own parser
// BEFORE any caller trusts it — proven, not assumed. If ssh2 ever ships
// without it, this throws loudly rather than silently falling back: the
// OpenSSH-format writer fallback would be untested dead weight.
// NOTE on the import shape: ssh2 is CommonJS, and its `utils` export is a
// nested object literal (`utils: { parseKey, ...require('./keygen.js'), ... }`)
// that Node's CJS named-export lexer cannot detect statically — `import { utils }
// from 'ssh2'` type-checks but throws at runtime under plain Node ESM ("does not
// provide an export named 'utils'"). Vitest masks this (its loader rewrites CJS),
// so only the BUILT server smoke proves it. Default import + destructure is the
// interop-safe shape here (esModuleInterop is on).
import ssh2 from 'ssh2';

const { utils } = ssh2;

export interface GeneratedKeyPair {
  /** OpenSSH-format private key PEM (-----BEGIN OPENSSH PRIVATE KEY-----). */
  privatePem: string;
  /** authorized_keys-style public line body: "<type> <base64-blob>". */
  publicBody: string;
  /** The base64 wire blob alone (registry pubBlob / authorized_keys column 2). */
  pubBlob: string;
}

const B64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

export function generateManagedKeyPair(): GeneratedKeyPair {
  const gen = (utils as unknown as { generateKeyPairSync?: (t: string) => { private: string; public: string } })
    .generateKeyPairSync;
  if (typeof gen !== 'function') {
    throw new Error(
      'the bundled ssh2 does not expose utils.generateKeyPairSync; key rotation is unavailable (refusing to guess a key format)',
    );
  }
  const kp = gen('ed25519');
  if (typeof kp?.private !== 'string' || typeof kp?.public !== 'string') {
    throw new Error('ssh2 generateKeyPairSync returned an unexpected shape');
  }
  // Prove the private key parses with ssh2's own reader before trusting it.
  // parseKey is typed `ParsedKey | Error`: it may report failure instead of
  // throwing, so both outcomes are checked here.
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
