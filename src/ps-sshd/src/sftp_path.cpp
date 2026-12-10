#include "sftp_path.h"

#include <vector>

namespace psshd {

FrameScan sftp_scan_frames(const uint8_t* data, size_t len) {
    FrameScan scan;
    // Mirrors libssh's SFTP_PACKET_SIZE_MAX (sftp_common.c).
    const size_t kMaxPacket = 0x10000000;
    size_t off = 0;
    while (off + 4 <= len) {
        const uint32_t plen = (static_cast<uint32_t>(data[off]) << 24) |
                              (static_cast<uint32_t>(data[off + 1]) << 16) |
                              (static_cast<uint32_t>(data[off + 2]) << 8) |
                              static_cast<uint32_t>(data[off + 3]);
        if (plen == 0 || static_cast<size_t>(plen) > kMaxPacket) {
            scan.malformed = true;
            return scan;
        }
        // The prefix counts everything after itself: a packet spans
        // 4 (prefix) + plen bytes.
        if (off + 4 + plen > len) break; // incomplete tail: wait for more
        off += 4 + plen;
        ++scan.packets;
    }
    scan.consumed = off;
    return scan;
}

namespace {
bool is_path_sep(char ch) { return ch == '\\' || ch == '/'; }

// Lexically resolves the segments in `body` (the path tail after an "X:"
// drive prefix) onto drive `drive`. "." segments are skipped; ".." pops the
// previous segment, clamped at the drive root (never above it). Separator
// style is irrelevant: both '\' and '/' delimit segments.
std::string normalize_after_drive(char drive, const std::string& body) {
    std::string canonical(1, static_cast<char>(
        (drive >= 'a' && drive <= 'z') ? drive - ('a' - 'A') : drive));
    canonical += ":\\";
    std::vector<std::string> segs;
    size_t i = 0;
    while (i < body.size()) {
        while (i < body.size() && is_path_sep(body[i])) ++i;
        const size_t start = i;
        while (i < body.size() && !is_path_sep(body[i])) ++i;
        if (i == start) continue;
        const std::string seg = body.substr(start, i - start);
        if (seg == ".") continue;
        if (seg == "..") {
            if (!segs.empty()) segs.pop_back(); // clamp at drive root
        } else {
            segs.push_back(seg);
        }
    }
    for (size_t k = 0; k < segs.size(); ++k) {
        if (k > 0) canonical += "\\";
        canonical += segs[k];
    }
    return canonical;
}
} // namespace

ResolvedPath sftp_resolve_path(const std::string& request_in,
                               const std::string& home) {
    ResolvedPath out;
    // Windows OpenSSH client shim (Task 6): the Win32 sftp client treats
    // "C:/..." as a RELATIVE path and joins it onto its cwd ("/"), producing
    // "/C:/...". Strip the leading slash only when a drive pattern
    // (/<letter>:) follows, so the request re-enters the absolute-path rules
    // below. "/foo" and other slash-led forms stay rejected.
    std::string request = request_in;
    if (request.size() >= 3 && request[0] == '/' &&
        ((request[1] >= 'a' && request[1] <= 'z') ||
         (request[1] >= 'A' && request[1] <= 'Z')) &&
        request[2] == ':') {
        request = request.substr(1);
    }
    if (request.empty() || request == ".") {
        out.ok = true;
        out.path = home;
        return out;
    }
    if (request == "..") {
        const size_t pos = home.find_last_of("\\/");
        if (pos == std::string::npos) {
            out.error = "home directory has no parent";
            return out;
        }
        std::string parent = home.substr(0, pos);
        if (parent.size() == 2 && parent[1] == ':') parent += "\\"; // drive root
        out.ok = true;
        out.path = parent;
        return out;
    }
    const bool drive_letter = request.size() >= 1 &&
        ((request[0] >= 'a' && request[0] <= 'z') ||
         (request[0] >= 'A' && request[0] <= 'Z'));
    if (drive_letter && request.size() >= 2 && request[1] == ':') {
        if (request.size() == 2 || !is_path_sep(request[2])) {
            out.error = "drive-relative paths are not allowed";
            return out;
        }
        out.ok = true;
        out.path = normalize_after_drive(request[0], request.substr(2));
        return out;
    }
    if (!request.empty() && request[0] == '\\') {
        out.error = "UNC paths are not allowed";
        return out;
    }
    if (!request.empty() && request[0] == '/') {
        out.error = "paths starting with '/' are not allowed; use a "
                    "drive-absolute path (X:\\...), the /C:/... client shim, "
                    "or a path relative to the home directory";
        return out;
    }
    // Relative class (draft-ietf-secsh-filexfer: no drive, no UNC, no
    // leading '/'): resolve against the session home directory. This is the
    // shape OpenSSH's scp sends for a bare destination ("host:file"); the
    // sftp client joins locally instead, which is why only scp hit this.
    // Traversal follows the same lexical normalization as absolute paths:
    // ".." pops segments clamped at the drive root. There is NO chroot —
    // the full-filesystem policy means a relative path may walk above the
    // home directory (documented deviation surface).
    const bool home_has_drive = home.size() >= 2 && home[1] == ':' &&
        ((home[0] >= 'a' && home[0] <= 'z') ||
         (home[0] >= 'A' && home[0] <= 'Z'));
    if (!home_has_drive) {
        out.error = "session home is not a drive-absolute path";
        return out;
    }
    out.ok = true;
    out.path = normalize_after_drive(home[0], home.substr(2) + "\\" + request);
    return out;
}

} // namespace psshd