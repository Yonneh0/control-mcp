// authorized_keys parsing. Pure string logic so it is unit-testable without
// libssh; the server layer compares a presented key's wire blob against blob_b64.
#pragma once

#include <set>
#include <string>
#include <vector>

namespace psshd {

struct AuthorizedKey {
    std::string key_type;  // e.g. ssh-ed25519
    std::string blob_b64;  // base64 of the wire blob (NO header, NO newline)
    std::string comment;   // trailing text, may be empty
    std::string options;   // raw option prefix, empty when none
};

// Parses OpenSSH authorized_keys text. Junk lines are skipped, not fatal: a
// malformed line must never lock out good keys, and must never add a key.
std::vector<AuthorizedKey> parse_authorized_keys(const std::string& text);

// Canonical single line for storage (options stripped).
std::string serialize_authorized_key(const AuthorizedKey& key);

// True when blob_b64 matches a presented wire blob (base64 of the same bytes).
bool key_blob_matches(const AuthorizedKey& stored, const std::string& presented_wire_blob);

// --- keygc: keypair classification + authorized_keys pruning (pure logic) ---

// One candidate keypair found by a keygc scan of an ssh dir: the private file
// <name> and the public file <name>.pub (either may be missing).
struct KeyPairInfo {
    std::string name;       // base name, e.g. "MYPC-20260101-secret"
    bool have_priv = false; // private key file exists
    bool have_pub = false;  // public key file (<name>.pub) exists
    std::string pub_blob;   // base64 wire blob from the .pub file; empty when
                            // absent or unparseable
};

enum class KeyPairVerdict { Keep, Delete };

struct PairVerdict {
    KeyPairVerdict verdict = KeyPairVerdict::Delete;
    std::string reason; // human-readable, for dry-run output
};

// KEEP iff the pair's public blob is present in the state authorized_keys set
// (the service still trusts it). Everything else is DELETE: missing or
// unparseable .pub, orphan (no private file), or a blob the state does not
// trust. Deliberately keyed on the state set so a key that is still authorized
// is never collected.
PairVerdict classify_keypair(const KeyPairInfo& pair,
                             const std::set<std::string>& state_blobs);

struct PruneResult {
    std::string kept_text;            // file content after pruning
    std::vector<std::string> removed; // removed lines, verbatim (no newline)
};

// Removes lines whose comment starts with "ps-sshd@" and whose blob is NOT in
// trusted_blobs. Every other line — the user's own keys, options lines,
// comments, junk, trusted ps-sshd lines — is kept byte-for-byte, so a file
// with nothing to remove round-trips identically (hash-stable).
PruneResult prune_authorized_keys(const std::string& text,
                                  const std::set<std::string>& trusted_blobs);

} // namespace psshd