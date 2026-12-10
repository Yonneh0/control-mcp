// Pure helpers for the SFTP subsystem: packet framing scans and path
// resolution. No filesystem access, no libssh, no Windows API — everything
// here is unit-testable in ps-sshd-tests (which links ps-sshd-core only).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace psshd {

// ---- SFTP packet framing -----------------------------------------------------
// Wire format: a 4-byte big-endian length prefix followed by that many bytes
// of packet (type byte + payload). The length counts everything after itself.

struct FrameScan {
    size_t consumed = 0;    // bytes of complete, well-framed packets at front
    size_t packets = 0;     // how many complete packets that is
    bool malformed = false; // a length prefix violated protocol limits
};

// Scans a buffer for complete SFTP packets from the front. Stops at the first
// incomplete tail (caller waits for more bytes) or a malformed length. The
// maximum packet size mirrors libssh's SFTP_PACKET_SIZE_MAX (256 MiB); a
// length of 0 is also invalid.
FrameScan sftp_scan_frames(const uint8_t* data, size_t len);

// ---- path resolution ----------------------------------------------------------
// Resolves an SFTP request path against the connection's home directory.
// Rules (deterministic, documented):
//   - "" or "."            -> home
//   - ".."                 -> parent of home
//   - "<drive>:\\..."      -> absolute Windows path: separators normalized to
//                              '\', duplicate separators collapsed, "." and
//                              ".." segments resolved lexically, ".." clamped
//                              at the drive root; drive letter uppercased
//   - "\\..." (UNC)        -> rejected: UNC paths are never allowed
//   - "/<drive>:..."       -> Windows OpenSSH client shim: the Win32 sftp
//                              client treats "C:/..." as relative and joins
//                              it onto its cwd ("/"), producing "/C:/...";
//                              the leading slash is stripped only when a
//                              drive pattern follows (see sftp_path.cpp)
//   - "/..." (no drive)    -> rejected: root-relative paths have no Windows
//                              meaning; use X:\..., the /C:/... shim, or a
//                              home-relative path
//   - everything else      -> RELATIVE (draft-ietf-secsh-filexfer): joined
//                              onto the home directory and normalized with
//                              the same lexical rules ("." skipped, ".."
//                              pops clamped at the drive root). This is the
//                              shape scp sends for a bare destination
//                              ("host:file"). NO chroot: the full-filesystem
//                              policy lets a relative path walk above home
//                              (documented deviation surface)
// Pure string logic: no filesystem queries are made.
struct ResolvedPath {
    bool ok = false;
    std::string path;  // valid when ok
    std::string error; // rejection reason when !ok
};

ResolvedPath sftp_resolve_path(const std::string& request,
                               const std::string& home);

} // namespace psshd