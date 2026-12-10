#include "util.h"

#include <windows.h>
#include <aclapi.h>
#include <shlobj.h>
#include <sddl.h>
#include <accctrl.h>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <algorithm>
#include <climits>
#include <cstdio>
#include <fstream>
#include <random>
#include <sstream>

namespace psshd {

// ---- base64 -----------------------------------------------------------------
static const char kB64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string base64_encode(const unsigned char* data, size_t len) {
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    for (; i + 2 < len; i += 3) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back(kB64[(v >> 6) & 63]);
        out.push_back(kB64[v & 63]);
    }
    size_t rem = len - i;
    if (rem == 1) {
        unsigned v = data[i] << 16;
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        unsigned v = (data[i] << 16) | (data[i + 1] << 8);
        out.push_back(kB64[(v >> 18) & 63]);
        out.push_back(kB64[(v >> 12) & 63]);
        out.push_back(kB64[(v >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

std::string base64_encode(const std::string& s) {
    return base64_encode(reinterpret_cast<const unsigned char*>(s.data()), s.size());
}

std::vector<unsigned char> base64_decode(const std::string& s) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    std::vector<unsigned char> out;
    int acc = 0, bits = 0;
    for (char c : s) {
        if (c == '=' || c == '\n' || c == '\r' || c == ' ') continue;
        int v = val(c);
        if (v < 0) return {};
        acc = (acc << 6) | v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<unsigned char>((acc >> bits) & 0xFF));
        }
    }
    return out;
}

// ---- charset ---------------------------------------------------------------
// S7/F4 (audit cycle 1): the sizing call can fail (n <= 0) on pathological
// input, and the old code did std::wstring w(n) with n == -1 -> size_t(-1) ->
// guaranteed bad_alloc or worse. Both directions now (1) refuse absurd inputs
// instead of allocating, (2) handle a failed sizing call, (3) on invalid UTF-8
// fall back to substitution semantics so downstream never sees UB. Note the
// conversions are length-explicit: embedded NUL bytes pass through as U+0000
// (or a literal NUL); consumers must NOT treat results as C strings.
namespace {
constexpr size_t kMaxConvBytes = 64ull * 1024 * 1024;
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) return {};
    if (s.size() > kMaxConvBytes || s.size() > static_cast<size_t>(INT_MAX)) return {};
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s.data(),
                                static_cast<int>(s.size()), nullptr, 0);
    const bool strict = n > 0;
    if (!strict) {
        // Invalid UTF-8 (truncated sequence, overlong encoding, surrogate
        // junk): retry with default (substitution) semantics; if even that
        // fails, refuse rather than hand back garbage.
        n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
        if (n <= 0) return {};
    }
    if (static_cast<size_t>(n) > kMaxConvBytes) return {};
    std::wstring w(static_cast<size_t>(n), L'\0');
    int used = MultiByteToWideChar(CP_UTF8, strict ? MB_ERR_INVALID_CHARS : 0, s.data(),
                                   static_cast<int>(s.size()), w.data(), n);
    if (used <= 0) return {};
    if (static_cast<size_t>(used) < w.size()) w.resize(static_cast<size_t>(used));
    return w;
}

std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    if (w.size() > kMaxConvBytes || w.size() > static_cast<size_t>(INT_MAX)) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0,
                                nullptr, nullptr);
    if (n <= 0) {
        // Unpaired surrogates / unconvertible units: a refusal here means
        // "unconvertible", not "empty string" — refuse rather than silently
        // drop data (the caller keeps its original buffer).
        return {};
    }
    if (static_cast<size_t>(n) > kMaxConvBytes) return {};
    std::string s(static_cast<size_t>(n), '\0');
    int used = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n,
                                   nullptr, nullptr);
    if (used <= 0) return {};
    if (static_cast<size_t>(used) < s.size()) s.resize(static_cast<size_t>(used));
    return s;
}

// ---- strict CLI numerics / path checks (S8/S10) -----------------------------
bool parse_uint_strict(const std::string& s, unsigned long long& out) {
    if (s.empty()) return false;
    unsigned long long v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false; // no sign, no whitespace, no junk
        const unsigned long long d = static_cast<unsigned long long>(c - '0');
        if (v > (ULLONG_MAX - d) / 10ULL) return false; // overflow
        v = v * 10ULL + d;
    }
    out = v;
    return true;
}

bool is_absolute_path(const std::string& s) {
    if (s.size() >= 3 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) &&
        s[1] == ':' && (s[2] == '\\' || s[2] == '/'))
        return true; // drive-absolute: C:\ or C:/
    if (s.size() >= 2 && s[0] == '\\' && s[1] == '\\') return true; // UNC \\server\share
    // NT device namespace: \??\C:\... — single leading backslash, explicit
    // prefix required so plain drive-rooted paths (\foo) stay rejected.
    return s.size() >= 4 && s[0] == '\\' && s[1] == '?' && s[2] == '?' && s[3] == '\\';
}

std::string encoded_command(const std::string& powershell_command) {
    if (powershell_command.empty()) return {};
    std::wstring w = utf8_to_wide(powershell_command);
    return base64_encode(reinterpret_cast<const unsigned char*>(w.data()), w.size() * sizeof(wchar_t));
}

// ---- sha256 / fingerprints --------------------------------------------------
std::string sha256_hex(const std::string& data) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return std::string(); // F15: OOM-only; callers treat empty as failure
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinal_ex(ctx, md, &mdlen);
    EVP_MD_CTX_free(ctx);
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(mdlen * 2);
    for (unsigned int i = 0; i < mdlen; ++i) {
        out.push_back(hex[md[i] >> 4]);
        out.push_back(hex[md[i] & 15]);
    }
    return out;
}

std::string sha256_file_hex(const std::string& path) {
    std::string data;
    if (!read_file(path, data)) return std::string();
    return sha256_hex(data);
}

std::string ssh_string_field(const std::string& field) {
    std::string out;
    uint32_t len = static_cast<uint32_t>(field.size());
    unsigned char buf[4] = {
        static_cast<unsigned char>((len >> 24) & 0xFF),
        static_cast<unsigned char>((len >> 16) & 0xFF),
        static_cast<unsigned char>((len >> 8) & 0xFF),
        static_cast<unsigned char>(len & 0xFF),
    };
    out.assign(reinterpret_cast<const char*>(buf), 4);
    out += field;
    return out;
}

std::string ssh_fingerprint(const std::string& wire_blob) {
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, wire_blob.data(), wire_blob.size());
    EVP_DigestFinal_ex(ctx, md, &mdlen);
    EVP_MD_CTX_free(ctx);
    std::string b64 = base64_encode(md, mdlen);
    for (char& c : b64) {
        if (c == '+') c = '-';
        else if (c == '/') c = '_';
    }
    while (!b64.empty() && b64.back() == '=') b64.pop_back();
    return b64;
}

// ---- paths / identity -------------------------------------------------------
std::string exe_dir() {
    wchar_t buf[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, buf, MAX_PATH);
    std::wstring w = buf;
    size_t pos = w.find_last_of(L"\\/");
    return wide_to_utf8(pos == std::wstring::npos ? std::wstring(L".") : w.substr(0, pos));
}

static std::string known_folder_path(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &raw))) return {};
    std::string s = wide_to_utf8(raw);
    CoTaskMemFree(raw);
    return s;
}

std::string program_data_dir() { return known_folder_path(FOLDERID_ProgramData); }
std::string local_appdata_dir() { return known_folder_path(FOLDERID_LocalAppData); }
std::string user_profile_dir() { return known_folder_path(FOLDERID_Profile); }

std::string user_ssh_dir() {
    std::string dir = join_path(user_profile_dir(), ".ssh");
    ensure_dir(dir);
    return dir;
}

bool is_admin() {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION elevation{};
    DWORD returned = 0;
    BOOL ok = GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &returned);
    CloseHandle(token);
    return ok && elevation.TokenIsElevated;
}

// CreateDirectoryW reports ERROR_ALREADY_EXISTS both when a DIRECTORY exists
// at the path and when a FILE does. Conflating them would hand callers a
// "ready" directory that is really a file, so accept the error only when the
// path genuinely is a directory.
static bool path_is_dir(const std::wstring& w) {
    const DWORD attr = GetFileAttributesW(w.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool ensure_dir(const std::string& path) {
    std::wstring w = utf8_to_wide(path);
    if (CreateDirectoryW(w.c_str(), nullptr)) return true;
    if (GetLastError() == ERROR_ALREADY_EXISTS) return path_is_dir(w);
    // create parents then retry
    size_t pos = w.find_last_of(L"\\/");
    if (pos == std::wstring::npos || pos == 0) return false;
    if (!ensure_dir(wide_to_utf8(w.substr(0, pos)))) return false;
    return CreateDirectoryW(w.c_str(), nullptr) ||
           (GetLastError() == ERROR_ALREADY_EXISTS && path_is_dir(w));
}

bool file_exists(const std::string& path) {
    DWORD attr = GetFileAttributesW(utf8_to_wide(path).c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool read_file(const std::string& path, std::string& out) {
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    std::ostringstream ss;
    ss << in.rdbuf();
    out = ss.str();
    return true;
}

bool write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write(content.data(), static_cast<std::streamsize>(content.size()));
    // Return only after the bytes have actually reached the file. Small
    // payloads (private keys!) sit entirely in the stream buffer, so write()
    // itself rarely fails — the failure (disk full, quota, ACL) surfaces at
    // flush/close. Checking f before the ofstream destructor ran would report
    // success for a truncated file (carryover claim, verified by reading).
    f.flush();
    if (f.fail()) return false;
    f.close();
    return !f.fail();
}

bool copy_file_atomic(const std::string& src, const std::string& dst) {
    std::string tmp = dst + ".tmp";
    if (!CopyFileW(utf8_to_wide(src).c_str(), utf8_to_wide(tmp).c_str(), FALSE)) return false;
    if (!MoveFileExW(utf8_to_wide(tmp).c_str(), utf8_to_wide(dst).c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED)) {
        DeleteFileW(utf8_to_wide(tmp).c_str());
        return false;
    }
    return true;
}

bool harden_acl(const std::string& path) {
    // SYSTEM + Administrators full control, inherited to children, nothing else.
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;SY)(A;OICI;GA;;;BA)", SDDL_REVISION_1, &sd, nullptr)) {
        return false;
    }
    PACL dacl = nullptr;
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    GetSecurityDescriptorDacl(sd, &present, &dacl, &defaulted);
    bool ok = false;
    if (present && dacl) {
        std::wstring w = utf8_to_wide(path);
        // PROTECTED_DACL strips ACEs inherited from the parent (e.g. the
        // BUILTIN\Users write ACEs C:\ProgramData propagates) and blocks
        // inheritance from re-adding them later.
        ok = SetNamedSecurityInfoW(const_cast<LPWSTR>(w.c_str()), SE_FILE_OBJECT,
                                   DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                                   nullptr, nullptr, dacl, nullptr) == ERROR_SUCCESS;
    }
    LocalFree(sd);
    return ok;
}

// ---- OpenSSL key material ---------------------------------------------------
static std::string ossl_error() {
    unsigned long e = ERR_get_error();
    char buf[256] = {0};
    if (e == 0) return "unknown openssl error";
    ERR_error_string_n(e, buf, sizeof(buf));
    return buf;
}

static bool ed25519_public(EVP_PKEY* pkey, KeyPairPem& out) {
    size_t publen = 0;
    if (EVP_PKEY_get_raw_public_key(pkey, nullptr, &publen) != 1 || publen != 32) return false;
    std::string pub(static_cast<size_t>(publen), '\0');
    if (EVP_PKEY_get_raw_public_key(pkey, reinterpret_cast<unsigned char*>(&pub[0]), &publen) != 1)
        return false;
    size_t prlen = 0;
    if (EVP_PKEY_get_raw_private_key(pkey, nullptr, &prlen) != 1 || prlen != 32) return false;
    std::string priv(static_cast<size_t>(prlen), '\0');
    if (EVP_PKEY_get_raw_private_key(pkey, reinterpret_cast<unsigned char*>(&priv[0]), &prlen) != 1)
        return false;
    out.raw_private = priv;
    std::string blob = ssh_string_field("ssh-ed25519") + ssh_string_field(pub);
    out.wire_blob = blob;
    // authorized_keys / .pub hold the base64 of the WIRE blob (algorithm string
    // plus key), not the bare key bytes - clients and ssh-keygen agree on that.
    out.public_openssh_line = "ssh-ed25519 " + base64_encode(reinterpret_cast<const unsigned char*>(blob.data()), blob.size());
    return true;
}

bool generate_ed25519(const std::string& comment, KeyPairPem& out, std::string& error) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!ctx) { error = ossl_error(); return false; }
    EVP_PKEY* pkey = nullptr;
    bool ok = EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_keygen(ctx, &pkey) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok || !pkey) {
        if (pkey) EVP_PKEY_free(pkey);
        error = ossl_error();
        return false;
    }
    BIO* bio = BIO_new(BIO_s_mem());
    bool wrote = bio && PEM_write_bio_PrivateKey(bio, pkey, nullptr, nullptr, 0, nullptr, nullptr) == 1;
    if (wrote) {
        BUF_MEM* mem = nullptr;
        BIO_get_mem_ptr(bio, &mem);
        out.private_pem.assign(mem->data, mem->length);
    }
    if (bio) BIO_free(bio);
    if (!wrote) {
        EVP_PKEY_free(pkey);
        error = ossl_error();
        return false;
    }
    if (!comment.empty()) out.public_openssh_line.reserve(64);
    bool pub_ok = ed25519_public(pkey, out);
    EVP_PKEY_free(pkey);
    if (!pub_ok) {
        error = "cannot extract ed25519 public key";
        return false;
    }
    if (!comment.empty()) out.public_openssh_line += " " + comment;
    error.clear();
    return true;
}

bool load_ed25519_pem(const std::string& pem, KeyPairPem& out, std::string& error) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) { error = "BIO failure"; return false; }
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    if (!pkey) {
        error = ossl_error();
        return false;
    }
    bool ok = EVP_PKEY_id(pkey) == EVP_PKEY_ED25519 && ed25519_public(pkey, out);
    EVP_PKEY_free(pkey);
    if (!ok) {
        error = "not a readable ed25519 private key";
        return false;
    }
    out.private_pem = pem;
    error.clear();
    return true;
}

static void append_u32be(std::string& out, uint32_t v) {
    unsigned char buf[4] = {
        static_cast<unsigned char>((v >> 24) & 0xFF),
        static_cast<unsigned char>((v >> 16) & 0xFF),
        static_cast<unsigned char>((v >> 8) & 0xFF),
        static_cast<unsigned char>(v & 0xFF),
    };
    out.append(reinterpret_cast<const char*>(buf), 4);
}

bool write_openssh_private_key(const std::string& path, const KeyPairPem& key,
                               std::string& error) {
    if (key.raw_private.size() != 32 || key.public_openssh_line.empty()) {
        error = "key material incomplete";
        return false;
    }
    // pubkey blob = string("ssh-ed25519") + string(pub32); pub32 is the tail of
    // the public line's base64, but we recompute from the wire blob instead.
    std::string pub32 = key.wire_blob.substr(key.wire_blob.size() - 32);
    std::string priv64 = key.raw_private + pub32;
    std::string pubkey_blob = ssh_string_field("ssh-ed25519") + ssh_string_field(pub32);

    std::random_device rd;
    uint32_t check = rd();
    std::string inner;
    append_u32be(inner, check);
    append_u32be(inner, check);
    inner += ssh_string_field("ssh-ed25519");
    inner += ssh_string_field(pub32);
    inner += ssh_string_field(priv64);
    inner += ssh_string_field(""); // comment field (empty allowed) - parser expects it
    size_t pad = (8 - (inner.size() % 8)) % 8;
    if (pad == 0) pad = 8;
    for (size_t i = 1; i <= pad; ++i) inner.push_back(static_cast<char>(i));

    std::string body;
    body.append("openssh-key-v1\0", 15); // magic, NUL included
    body += ssh_string_field("none");    // cipher
    body += ssh_string_field("none");    // kdf
    body += ssh_string_field("");        // kdf options
    append_u32be(body, 1);               // num keys
    body += ssh_string_field(pubkey_blob);
    body += ssh_string_field(inner);

    std::string b64 = base64_encode(reinterpret_cast<const unsigned char*>(body.data()), body.size());
    std::string file = "-----BEGIN OPENSSH PRIVATE KEY-----\n";
    for (size_t i = 0; i < b64.size(); i += 70) {
        file += b64.substr(i, 70);
        file += "\n";
    }
    file += "-----END OPENSSH PRIVATE KEY-----\n";
    if (!write_file(path, file)) {
        error = "cannot write " + path;
        return false;
    }
    error.clear();
    return true;
}

std::string join_path(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    if (a.back() == '\\' || a.back() == '/') return a + b;
    return a + "\\" + b;
}

std::string dir_name(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    return pos == std::string::npos ? std::string(".") : path.substr(0, pos);
}

std::string base_name(const std::string& path) {
    size_t pos = path.find_last_of("\\/");
    return pos == std::string::npos ? path : path.substr(pos + 1);
}

std::string replace_ext(const std::string& path, const std::string& ext) {
    std::string base = base_name(path);
    size_t dot = base.find_last_of('.');
    std::string stem = dot == std::string::npos ? base : base.substr(0, dot);
    return join_path(dir_name(path), stem + ext);
}

// ---- polling / operator gates ------------------------------------------------
int poll_backoff_ms(int attempt, int base_ms, int cap_ms) {
    if (attempt < 1) attempt = 1;
    if (base_ms < 1) base_ms = 1;
    if (cap_ms < base_ms) cap_ms = base_ms;
    long long delay = base_ms;
    for (int i = 1; i < attempt && delay < cap_ms; ++i) {
        long long next = delay * 2;
        delay = (next > cap_ms) ? cap_ms : next;
    }
    return static_cast<int>(delay);
}

std::string task_gate_refusal(bool task_present, const std::string& mode,
                              const std::string& remedy) {
    if (task_present) return std::string();
    return "ps-sshd " + mode + ": scheduled task not registered; " + remedy;
}

} // namespace psshd