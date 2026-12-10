// Pure + Win32-enumeration helpers for the SFTP directory-listing op set
// (Task 6, SFTP Phase 1: OPENDIR/READDIR/READDIR_EX/STAT/LSTAT/CLOSE).
//
// Split:
//   - everything attribute/error/name related is a PURE function of its
//     inputs (unit-tested in ps-sshd-tests without touching a disk);
//   - DirEnumerator is the thin FindFirstFileW/FindNextFileW wrapper the
//     event-loop pump uses for SSH_FXP_READDIR; smoke-tested against a
//     temporary directory (including a non-ASCII file name).
//
// Vendor references (libssh 0.12.2; buildtree
// vendor/vcpkg/buildtrees/libssh/src/libssh-0-11d2b35ece.clean, installed
// headers byte-identical to the buildtree's include/libssh/sftp.h):
//   - Wire format: buffer_add_attributes() (src/sftp_common.c:225) serializes
//     only SSH_FILEXFER_ATTR_{SIZE,UIDGID,PERMISSIONS,ACCMODTIME}. We set
//     SIZE|PERMISSIONS|ACCMODTIME and deliberately omit UIDGID: Windows has
//     no uid/gid model; the long name carries 0/0 placeholders like a minimal
//     POSIX listing (the vendor's stat_to_filexfer_attrib, sftpserver.c:1021,
//     sets UIDGID from POSIX stat — not applicable here).
//   - Long-name layout mirrors readdir_long_name() (sftpserver.c, mirror
//     :1809-1898): "<type><9 perms> <nlink:3> <uid> <gid> <size> <mtime>
//     <name>", truncated at MAX_LONG_NAME_LEN (350, sftpserver.c:61). Byte
//     truncation can split a multi-byte UTF-8 sequence at the bound — the
//     vendor behaves identically (snprintf) and longname is display-only;
//     the authoritative name is the separate filename field.
//   - READDIR batch size mirrors MAX_ENTRIES_NUM_IN_PACKET (50,
//     sftpserver.c:60).
//   - Error mapping mirrors unix_errno_to_ssh_stat() policy (sftpserver.c:988:
//     ENOENT/ENOTDIR->NO_SUCH_FILE; EACCES/EPERM->PERMISSION_DENIED;
//     EINVAL/ENAMETOOLONG->BAD_MESSAGE; default FAILURE) onto Win32 codes.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace psshd {

// ---- file facts (the seam between Win32 enumeration and pure mapping) ----

struct FileEntryInfo {
    bool is_directory = false;      // FILE_ATTRIBUTE_DIRECTORY
    bool is_reparse_point = false;  // FILE_ATTRIBUTE_REPARSE_POINT (symlink/junction)
    bool read_only = false;         // FILE_ATTRIBUTE_READONLY
    uint64_t size = 0;              // nFileSize (high<<32 | low)
    uint64_t last_write_filetime = 0;     // FILETIME: 100 ns ticks since 1601-01-01
    uint64_t last_access_filetime = 0;    // ditto (NTFS last-access updates are often
                                          // disabled; callers may mirror write time)
};

// FileEntryInfo from raw WIN32_FIND_DATAW fields. Plain uint32_t parameters
// keep this header windows.h-free; server.cpp and the enumerator pass the
// struct members straight through.
FileEntryInfo sftp_entry_info_from_win32(uint32_t file_attributes,
                                         uint32_t size_high, uint32_t size_low,
                                         uint32_t mtime_high, uint32_t mtime_low,
                                         uint32_t atime_high, uint32_t atime_low);

// ---- attribute mapping (pure) ----

// SSH_FILEXFER_ATTR_* bits we serialize: SIZE(0x1)|PERMISSIONS(0x4)|
// ACMODTIME(0x8). UIDGID(0x2) is deliberately never set (see header comment).
uint32_t sftp_attr_flags();

// Synthesized st_mode-equivalent: vendored SSH_S_IF* type bits (IFDIR 0040000,
// IFREG 0100000, IFLNK 0120000) plus rwx from the Windows attributes.
// Reparse points get the symlink convention (0120777); read-only strips write
// bits (0755->0555, 0644->0444).
uint32_t sftp_permissions_for(const FileEntryInfo& info);

// SETSTAT/FSETSTAT policy (Task 8 S8.1, lead ruling): the only attribute the
// server acts on is the write permission — requested mode with ANY owner,
// group or other write bit (mask 0222) clears FILE_ATTRIBUTE_READONLY, a mode
// with no write bits at all sets it. Everything else a client may request
// (SIZE/truncate, UIDGID/chown, ACMODTIME/utimes, ACLs) is accepted and
// ignored with SSH_FX_OK — documented deviation, Windows has no uid/gid and
// no per-mode write bit beyond the read-only attribute.
// Pure: unit-tested in ps-sshd-tests.
bool sftp_mode_wants_readonly(uint32_t mode);

// Flips (or clears) FILE_ATTRIBUTE_READONLY in a raw attribute word and
// returns the new word. Pure: unit-tested.
uint32_t sftp_apply_readonly(uint32_t file_attributes, bool readonly);

// SSH_FILEXFER_TYPE_* values: 1=regular, 2=directory, 3=symlink.
uint8_t sftp_type_for(const FileEntryInfo& info);

// FILETIME (100 ns ticks since 1601-01-01) -> Unix seconds. Returns 0 for an
// absent (0) or pre-1970 timestamp; truncates, never rounds.
uint64_t sftp_filetime_to_epoch(uint64_t filetime);

// ctime(3)-style rendering of the kind libssh's readdir_long_name emits via
// ctime_r(): "Mmm d HH:MM:SS YYYY", day space-padded to two columns, local
// time, year always shown (no six-month rule — deterministic and unambiguous).
std::string sftp_format_mtime(uint64_t epoch);

// "<type><9 perms> <nlink:3> <uid> <gid> <size> <mtime> <name>" with nlink=1
// and uid=gid=0 (no Windows ownership model), truncated at 350 bytes like the
// vendor's MAX_LONG_NAME_LEN. Deterministic for (name, info).
std::string sftp_long_name(const std::string& name, const FileEntryInfo& info);

// ---- error mapping (pure) ----

// Win32 GetLastError code -> SSH_FX_* status value. Mirrors the vendor policy
// (unix_errno_to_ssh_stat, sftpserver.c:988) onto Windows codes:
//   ERROR_FILE_NOT_FOUND(2) / ERROR_PATH_NOT_FOUND(3) -> SSH_FX_NO_SUCH_FILE
//     (Find* reports ERROR_PATH_NOT_FOUND when a path component is not a
//     directory — the POSIX ENOTDIR analogue)
//   ERROR_ACCESS_DENIED(5)                            -> SSH_FX_PERMISSION_DENIED
//   ERROR_FILE_EXISTS(80) / ERROR_ALREADY_EXISTS(183) -> SSH_FX_FILE_ALREADY_EXISTS
//     (Task 8: MKDIR/RENAME collisions; sftp.h:1420)
//   ERROR_INVALID_NAME(123) / ERROR_FILENAME_EXCED_RANGE(206) -> SSH_FX_BAD_MESSAGE
//   ERROR_DIR_NOT_EMPTY(145)                         -> SSH_FX_FAILURE
//     (libssh 0.11 defines no SSH_FX_DIR_NOT_EMPTY — the SSH_FX_* block stops
//     at 13, sftp.h:1398-1424 — and the vendor maps ENOTEMPTY through its
//     default arm, sftpserver.c:1012-1013; keeping the vendor result)
//   everything else                                  -> SSH_FX_FAILURE
uint32_t sftp_fx_from_win32_error(uint32_t win32_error);

// ---- SSH_FXP_OPEN flag translation (pure; Task 7 S7.2) ----

// Result of translating an SSH_FXP_OPEN pflags word into CreateFileW
// parameters. Kept pure so the mapping is unit-testable without a disk;
// server.cpp adds the share mode (always READ|WRITE|DELETE) and calls
// CreateFileW. Vendor basis: the sample server's process_open
// (buildtree sftpserver.c:1115-1196) — the READ/WRITE bit ladder
// (:1135-1161) and the APPEND/CREAT/TRUNC accumulation inside the WRITE
// branch (:1144-1154). SSH_FXF_* values from the installed sftp.h:1429-1435
// (READ 0x01, WRITE 0x02, APPEND 0x04, CREAT 0x08, TRUNC 0x10, EXCL 0x20,
// TEXT 0x40).
struct SftpOpenPlan {
    bool ok = false;
    uint32_t access = 0;      // CreateFileW dwDesiredAccess
    uint32_t creation = 0;    // CreateFileW dwCreationDisposition
    bool append = false;      // SSH_FXF_APPEND seen: writes forced to EOF
    uint32_t fx = 0;          // SSH_FX_* reply status when !ok
    const char* message = ""; // status message when !ok
};

// Flags carrying neither SSH_FXF_READ nor SSH_FXF_WRITE are rejected with
// SSH_FX_FAILURE "Flag error" (vendor parity, sftpserver.c:1157-1160);
// unknown high bits are ignored (the vendor tests known bits only).
// Documented deviations from the vendor sample:
//  - SSH_FXF_EXCL is honoured (CREATE_NEW); the vendor ignores it.
//  - SSH_FXF_TEXT is accepted and ignored (no Windows text-mode equivalent;
//    the vendor also ignores it).
// A READ-only open ignores APPEND/CREAT/TRUNC/EXCL exactly like the vendor's
// O_RDONLY branch (:1155-1156). TRUNC without WRITE maps to
// TRUNCATE_EXISTING, which fails at runtime with ACCESS_DENIED on a
// read-only handle — the intended PERMISSION_DENIED path.
SftpOpenPlan sftp_open_plan(uint32_t flags);

// Server cap for one SSH_FXP_READ payload (bytes). The vendor sample is
// uncapped (malloc of client_msg->len, sftpserver.c:1232) but rejects
// lengths above MAX_PACKET_LEN-1024 outright (:151-157), and the protocol
// frame allows SFTP_PACKET_SIZE_MAX = 0x10000000 (sftp_common.c:40).
// 64 KiB bounds one event-thread read (S6.5 blocking-IO policy) while
// staying above the 32 KiB chunk ssh2's fastXfer uses (SFTP.js:2187);
// clients asking for more get a short read and loop — ssh2's readFile does
// exactly that (SFTP.js:575-586).
constexpr uint32_t kSftpReadCap = 64 * 1024;

// ---- audit hygiene (pure) ----

// Longest path body kept in an audit line; longer paths are cut and marked
// (Task 6 S6.4 bound).
constexpr size_t kAuditPathMax = 180;
std::string sftp_truncate_for_audit(const std::string& path);

// Human-readable name for an SSH_FX status value (the SFTP draft's status
// table, vendored sftp.h:1398-1424). Values outside the table map to
// "unknown status (N)".
std::string sftp_fx_name(uint32_t fx);

// The "err" field of an sftp_op audit line (Task 8 defect D1): precedence
// is an explicit caller detail, else the Win32 system message for
// win32_error with "(win32 N)" appended, else the fx name. SSH_FX_OK and
// SSH_FX_EOF are normal conditions and produce "" (EOF is a successful
// end-of-listing signal, not an error). Bounding is the caller's job —
// apply sftp_truncate_for_audit, the same bound as the path field.
std::string sftp_audit_err_detail(uint32_t fx, uint32_t win32_error,
                                  const std::string& detail);

// ---- Win32 enumeration (the only non-pure piece; smoke-tested) ----

struct SftpDirEntry {
    std::string name;  // UTF-8 (the wire encoding for SFTP names)
    FileEntryInfo info;
};

// FindFirstFileW/FindNextFileW wrapper over one directory. The constructor
// opens "<dir>\*" (or "<dir>*" at a drive root) eagerly so OPENDIR can fail
// fast like POSIX opendir(); the first batch comes from that open, later
// batches from FindNextFileW. Win32 enumeration yields "." and ".." entries
// (verified empirically on this host — Task 6 S6.3); the enumerator filters
// them out: the names are reserved, so no real entry collides with the
// filter, and SFTP listings show neither.
class DirEnumerator {
public:
    // Vendor batch cap (MAX_ENTRIES_NUM_IN_PACKET, sftpserver.c:60).
    static constexpr size_t kReaddirBatch = 50;

    // Default-constructed for the tagged SftpHandle table (Task 7): a kFile
    // handle carries one in the idle state. Safe — every member has an
    // in-class initializer and close() guards on find_ == nullptr.
    DirEnumerator() = default;

    explicit DirEnumerator(std::wstring dir);
    ~DirEnumerator();
    DirEnumerator(const DirEnumerator&) = delete;
    DirEnumerator& operator=(const DirEnumerator&) = delete;

    bool open_failed() const;     // the constructor's FindFirstFileW failed
    uint32_t open_error() const;  // GetLastError of that failure
    bool exhausted() const;       // enumeration is past its end (EOF)
    uint32_t error_code() const;  // GetLastError of the last failed step

    // Appends up to max entries to out. Returns true on success — an empty
    // out with exhausted() set means end-of-directory (the pump replies
    // SSH_FX_EOF, vendor parity). Returns false only on an enumeration
    // error; error_code() then holds the Win32 code.
    bool next_batch(std::vector<SftpDirEntry>& out, size_t max);

    void close();  // FindClose; safe to call twice or after exhaustion

private:
    void* find_ = nullptr;  // HANDLE, kept opaque to avoid windows.h here
    bool pending_valid_ = false;
    SftpDirEntry pending_;
    bool open_failed_ = false;
    bool exhausted_ = false;
    uint32_t open_err_ = 0;
    uint32_t err_ = 0;
};

}  // namespace psshd