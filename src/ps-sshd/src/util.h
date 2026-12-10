// Shared primitives: encoding, paths, elevation checks, key material.
// No libssh dependency here on purpose - everything in this header is unit-testable.
#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace psshd {

// ---- encoding -------------------------------------------------------------
std::string base64_encode(const unsigned char* data, size_t len);
std::string base64_encode(const std::string& s);
std::vector<unsigned char> base64_decode(const std::string& s); // empty vector on invalid input

std::wstring utf8_to_wide(const std::string& s);
std::string wide_to_utf8(const std::wstring& s);

// Strict unsigned-integer parse for CLI numerics (S10): digits only, no sign,
// no surrounding whitespace, no trailing junk; overflow is a parse failure.
// Pure, so tests can table-drive it.
bool parse_uint_strict(const std::string& s, unsigned long long& out);

// Windows absolute-path check (S8): drive-absolute (C:\ or C:/) or UNC
// (\\server\share, which also covers \\?\). Relative, drive-relative (C:foo)
// and drive-rooted-but-relative (\foo) are NOT absolute. Pure.
bool is_absolute_path(const std::string& s);

// powershell -EncodedCommand wants base64 of UTF-16LE; empty command -> empty string.
std::string encoded_command(const std::string& powershell_command);

std::string sha256_hex(const std::string& data);
std::string sha256_file_hex(const std::string& path); // hex SHA256 of file bytes; empty if unreadable
// ssh-keygen-style fingerprint: sha256 over the wire blob, base64url without padding.
std::string ssh_fingerprint(const std::string& wire_blob);

// OpenSSH wire format: u32be length-prefixed strings.
std::string ssh_string_field(const std::string& field);

// ---- filesystem / identity -------------------------------------------------
std::string exe_dir();
std::string program_data_dir();
std::string local_appdata_dir();
std::string user_profile_dir();
std::string user_ssh_dir(); // %USERPROFILE%\.ssh, created if missing

bool is_admin();
bool ensure_dir(const std::string& path);
bool read_file(const std::string& path, std::string& out);
bool write_file(const std::string& path, const std::string& content);
bool file_exists(const std::string& path);
// Copy src->dst via dst.tmp then replace; returns false and leaves dst alone on failure.
bool copy_file_atomic(const std::string& src, const std::string& dst);

// Restrict a file/dir ACL to SYSTEM + Administrators (full control).
bool harden_acl(const std::string& path);

// ---- polling / operator gates ------------------------------------------------
// Exponential backoff for polling loops: attempt is 1-based, the delay doubles
// from base_ms per attempt and is clamped to cap_ms. Pure, so tests can
// table-drive it.
int poll_backoff_ms(int attempt, int base_ms, int cap_ms);
// Gate for modes that require a pre-registered scheduled task: returns the
// operator-facing refusal when the task is absent, empty string when present
// (caller proceeds).
std::string task_gate_refusal(bool task_present, const std::string& mode,
                              const std::string& remedy);

// ---- key material (OpenSSL) -------------------------------------------------
struct KeyPairPem {
    std::string private_pem; // PKCS#8 PEM (host keys, libssh-readable)
    std::string raw_private; // 32-byte ed25519 seed
    std::string public_openssh_line; // "ssh-ed25519 <b64> <comment>" as in authorized_keys
    std::string wire_blob; // raw ssh wire blob (algorithm + key) for fingerprints
};
// Generates an ed25519 keypair. comment goes into the public line.
bool generate_ed25519(const std::string& comment, KeyPairPem& out, std::string& error);
// Reads a PKCS#8 ed25519 PEM back out (for host keys / client keys we already wrote).
bool load_ed25519_pem(const std::string& pem, KeyPairPem& out, std::string& error);
// Writes the "-----BEGIN OPENSSH PRIVATE KEY-----" form that openssh clients
// (including the Windows one) actually accept for ed25519.
bool write_openssh_private_key(const std::string& path, const KeyPairPem& key,
                               std::string& error);

std::string join_path(const std::string& a, const std::string& b);
std::string dir_name(const std::string& path);
std::string base_name(const std::string& path);
std::string replace_ext(const std::string& path, const std::string& ext);

} // namespace psshd