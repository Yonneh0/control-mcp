#include "authz.h"
#include "util.h"

#include <cctype>

namespace psshd {

static const char* kKnownTypes[] = {
    "ssh-ed25519",
    "ssh-rsa",
    "rsa-sha2-256",
    "rsa-sha2-512",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
};
static const size_t kTypeCount = sizeof(kKnownTypes) / sizeof(kKnownTypes[0]);

static bool is_key_type(const std::string& s) {
    for (size_t i = 0; i < kTypeCount; ++i) {
        if (s == kKnownTypes[i]) return true;
    }
    return false;
}

static std::string trim(const std::string& s) {
    size_t b = s.find_first_not_of(" \t\r\n");
    if (b == std::string::npos) return {};
    size_t e = s.find_last_not_of(" \t\r\n");
    return s.substr(b, e - b + 1);
}

// Splits into whitespace-delimited tokens that respect double quotes
// (authorized_keys options may contain quoted spaces). Returns token spans.
struct Span {
    size_t start;
    size_t end;
};

static std::vector<Span> tokenize(const std::string& line) {
    std::vector<Span> out;
    size_t i = 0;
    while (i < line.size()) {
        while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
        if (i >= line.size()) break;
        size_t start = i;
        bool quoted = false;
        if (line[i] == '"') {
            quoted = true;
            ++i;
            while (i < line.size() && line[i] != '"') {
                if (line[i] == '\\' && i + 1 < line.size()) ++i;
                ++i;
            }
            if (i < line.size()) ++i; // closing quote
        } else {
            while (i < line.size() && line[i] != ' ' && line[i] != '\t') ++i;
        }
        out.push_back(Span{start, i});
    }
    return out;
}

std::vector<AuthorizedKey> parse_authorized_keys(const std::string& text) {
    std::vector<AuthorizedKey> out;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        std::string line = text.substr(pos, nl == std::string::npos ? std::string::npos : nl - pos);
        pos = nl == std::string::npos ? text.size() + 1 : nl + 1;
        std::string trimmed = trim(line);
        if (trimmed.empty() || trimmed[0] == '#') continue;

        std::vector<Span> spans = tokenize(trimmed);
        if (spans.size() < 2) continue;
        size_t type_idx = spans.size();
        for (size_t i = 0; i < spans.size(); ++i) {
            std::string tok = trimmed.substr(spans[i].start, spans[i].end - spans[i].start);
            if (is_key_type(tok)) { type_idx = i; break; }
        }
        if (type_idx == spans.size() || type_idx + 1 >= spans.size()) continue; // no keytype or no blob
        AuthorizedKey key;
        key.key_type = trimmed.substr(spans[type_idx].start, spans[type_idx].end - spans[type_idx].start);
        Span blob = spans[type_idx + 1];
        key.blob_b64 = trimmed.substr(blob.start, blob.end - blob.start);
        if (base64_decode(key.blob_b64).empty()) continue; // not base64 -> junk line, skip
        for (size_t i = 0; i < type_idx; ++i) {
            if (!key.options.empty()) key.options += " ";
            key.options += trimmed.substr(spans[i].start, spans[i].end - spans[i].start);
        }
        size_t comment_start = blob.end;
        while (comment_start < trimmed.size() && (trimmed[comment_start] == ' ' || trimmed[comment_start] == '\t')) ++comment_start;
        key.comment = trimmed.substr(comment_start);
        out.push_back(std::move(key));
    }
    return out;
}

std::string serialize_authorized_key(const AuthorizedKey& key) {
    return key.key_type + " " + key.blob_b64 + (key.comment.empty() ? std::string() : " " + key.comment) + "\n";
}

bool key_blob_matches(const AuthorizedKey& stored, const std::string& presented_wire_blob) {
    // Both sides are the same bytes; compare base64 of the stored blob against
    // base64 of the presented blob so we never touch raw binary comparatively.
    return stored.blob_b64 == base64_encode(presented_wire_blob);
}

PairVerdict classify_keypair(const KeyPairInfo& pair,
                             const std::set<std::string>& state_blobs) {
    if (!pair.have_pub) return {KeyPairVerdict::Delete, "no public key file"};
    if (pair.pub_blob.empty())
        return {KeyPairVerdict::Delete, "public key unparseable"};
    if (state_blobs.count(pair.pub_blob))
        return {KeyPairVerdict::Keep, "blob present in state authorized_keys"};
    if (!pair.have_priv)
        return {KeyPairVerdict::Delete, "blob not trusted; private file missing (orphan)"};
    return {KeyPairVerdict::Delete, "blob not trusted by state authorized_keys"};
}

PruneResult prune_authorized_keys(const std::string& text,
                                  const std::set<std::string>& trusted_blobs) {
    PruneResult out;
    size_t pos = 0;
    while (pos <= text.size()) {
        size_t nl = text.find('\n', pos);
        bool has_nl = nl != std::string::npos;
        std::string line = text.substr(pos, has_nl ? nl - pos : std::string::npos);
        // Inspect without the CR, but keep the original bytes for kept lines so
        // a no-op prune round-trips the file exactly.
        std::string inspect = line;
        if (!inspect.empty() && inspect.back() == '\r') inspect.pop_back();
        bool remove = false;
        std::vector<AuthorizedKey> keys = parse_authorized_keys(inspect);
        if (keys.size() == 1) {
            const AuthorizedKey& k = keys[0];
            if (k.comment.compare(0, 8, "ps-sshd@") == 0 &&
                !trusted_blobs.count(k.blob_b64))
                remove = true;
        }
        if (remove) {
            out.removed.push_back(line);
        } else {
            out.kept_text += line;
            if (has_nl) out.kept_text += '\n';
        }
        if (!has_nl) break;
        pos = nl + 1;
    }
    return out;
}

} // namespace psshd