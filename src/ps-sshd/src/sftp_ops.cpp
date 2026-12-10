#include "sftp_ops.h"

#include "util.h"

#include <libssh/sftp.h>

#include <windows.h>

#include <cstdio>
#include <ctime>
#include <cwchar>

namespace psshd {
namespace {

// 100 ns ticks between 1601-01-01 (FILETIME epoch) and 1970-01-01 (Unix).
constexpr uint64_t kFiletimeEpochDelta = 116444736000000000ULL;

// Vendor parity: MAX_LONG_NAME_LEN (buildtree sftpserver.c:61).
constexpr size_t kLongNameMax = 350;

const char* const kMonths[] = {"Jan", "Feb", "Mar", "Apr", "May", "Jun",
                               "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

}  // namespace

FileEntryInfo sftp_entry_info_from_win32(uint32_t file_attributes,
                                         uint32_t size_high, uint32_t size_low,
                                         uint32_t mtime_high, uint32_t mtime_low,
                                         uint32_t atime_high, uint32_t atime_low) {
    FileEntryInfo info;
    info.is_directory = (file_attributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
    info.is_reparse_point = (file_attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    info.read_only = (file_attributes & FILE_ATTRIBUTE_READONLY) != 0;
    info.size = (static_cast<uint64_t>(size_high) << 32) | size_low;
    info.last_write_filetime =
        (static_cast<uint64_t>(mtime_high) << 32) | mtime_low;
    info.last_access_filetime =
        (static_cast<uint64_t>(atime_high) << 32) | atime_low;
    return info;
}

uint32_t sftp_attr_flags() {
    // SIZE | PERMISSIONS | ACMODTIME — the v3-serializable subset minus
    // UIDGID (values per the vendored sftp.h SSH_FILEXFER_ATTR_* block;
    // buffer_add_attributes serializes exactly these plus UIDGID).
    return SSH_FILEXFER_ATTR_SIZE | SSH_FILEXFER_ATTR_PERMISSIONS |
           SSH_FILEXFER_ATTR_ACMODTIME;
}

uint32_t sftp_permissions_for(const FileEntryInfo& info) {
    if (info.is_reparse_point) {
        return SSH_S_IFLNK | 0777u;  // symlink convention
    }
    if (info.is_directory) {
        return SSH_S_IFDIR | (info.read_only ? 0555u : 0755u);
    }
    return SSH_S_IFREG | (info.read_only ? 0444u : 0644u);
}

uint8_t sftp_type_for(const FileEntryInfo& info) {
    if (info.is_reparse_point) return SSH_FILEXFER_TYPE_SYMLINK;
    if (info.is_directory) return SSH_FILEXFER_TYPE_DIRECTORY;
    return SSH_FILEXFER_TYPE_REGULAR;
}

uint64_t sftp_filetime_to_epoch(uint64_t filetime) {
    if (filetime < kFiletimeEpochDelta) return 0;
    return (filetime - kFiletimeEpochDelta) / 10000000ULL;
}

std::string sftp_format_mtime(uint64_t epoch) {
    const time_t t = static_cast<time_t>(epoch);
    std::tm local{};
    localtime_s(&local, &t);
    char buf[40];
    std::snprintf(buf, sizeof(buf), "%s %2d %02d:%02d:%02d %04d",
                  kMonths[local.tm_mon], local.tm_mday, local.tm_hour,
                  local.tm_min, local.tm_sec, local.tm_year + 1900);
    return buf;
}

std::string sftp_long_name(const std::string& name, const FileEntryInfo& info) {
    const uint32_t mode = sftp_permissions_for(info);
    std::string out;
    out.reserve(96 + name.size());
    out += info.is_reparse_point ? 'l' : (info.is_directory ? 'd' : '-');
    out += (mode & 0400u) ? 'r' : '-';
    out += (mode & 0200u) ? 'w' : '-';
    out += (mode & 0100u) ? 'x' : '-';
    out += (mode & 0040u) ? 'r' : '-';
    out += (mode & 0020u) ? 'w' : '-';
    out += (mode & 0010u) ? 'x' : '-';
    out += (mode & 0004u) ? 'r' : '-';
    out += (mode & 0002u) ? 'w' : '-';
    out += (mode & 0001u) ? 'x' : '-';
    char tail[1024];
    const std::string mtime =
        sftp_format_mtime(sftp_filetime_to_epoch(info.last_write_filetime));
    std::snprintf(tail, sizeof(tail), " %3d %d %d %llu %s %s", 1, 0, 0,
                  static_cast<unsigned long long>(info.size), mtime.c_str(),
                  name.c_str());
    out += tail;
    // Vendor bound; byte truncation can split a multi-byte UTF-8 sequence —
    // identical to the vendor's snprintf behavior, and longname is
    // display-only (the filename field is authoritative). See header comment.
    if (out.size() > kLongNameMax) out.resize(kLongNameMax);
    return out;
}

bool sftp_mode_wants_readonly(uint32_t mode) {
    // Lead ruling (Task 8 S8.1): any owner/group/other write bit
    // (0200/0020/0002) means the entry is writable -> READONLY off; a mode
    // with no write bits at all (0444, 0555, 0400, 0000, ...) -> READONLY on.
    return (mode & 0222u) == 0;
}

uint32_t sftp_apply_readonly(uint32_t file_attributes, bool readonly) {
    if (readonly) return file_attributes | FILE_ATTRIBUTE_READONLY;
    return file_attributes & ~static_cast<uint32_t>(FILE_ATTRIBUTE_READONLY);
}

uint32_t sftp_fx_from_win32_error(uint32_t win32_error) {
    switch (win32_error) {
    case 2:   // ERROR_FILE_NOT_FOUND
    case 3:   // ERROR_PATH_NOT_FOUND — Find* also reports this when a path
              // component is not a directory (the POSIX ENOTDIR analogue)
        return SSH_FX_NO_SUCH_FILE;
    case 5:   // ERROR_ACCESS_DENIED
        return SSH_FX_PERMISSION_DENIED;
    case 80:  // ERROR_FILE_EXISTS (CreateDirectory onto an existing entry)
    case 183: // ERROR_ALREADY_EXISTS
        return SSH_FX_FILE_ALREADY_EXISTS;
    case 145: // ERROR_DIR_NOT_EMPTY — no SSH_FX_DIR_NOT_EMPTY exists in
              // libssh 0.11 (SSH_FX_* block ends at 13, vendored sftp.h:
              // 1398-1424) and the vendor maps ENOTEMPTY through its default
              // arm (sftpserver.c:1012-1013), so the vendor result stands.
        return SSH_FX_FAILURE;
    case 123: // ERROR_INVALID_NAME (syntax) — the EINVAL analogue
    case 206: // ERROR_FILENAME_EXCED_RANGE — the ENAMETOOLONG analogue
        return SSH_FX_BAD_MESSAGE;
    default:
        return SSH_FX_FAILURE;
    }
}

std::string sftp_truncate_for_audit(const std::string& path) {
    if (path.size() <= kAuditPathMax) return path;
    return path.substr(0, kAuditPathMax) + "...[truncated]";
}

std::string sftp_fx_name(uint32_t fx) {
    switch (fx) {
    case SSH_FX_OK: return "ok";
    case SSH_FX_EOF: return "end of file";
    case SSH_FX_NO_SUCH_FILE: return "no such file";
    case SSH_FX_PERMISSION_DENIED: return "permission denied";
    case SSH_FX_FAILURE: return "failure";
    case SSH_FX_BAD_MESSAGE: return "bad message";
    case SSH_FX_NO_CONNECTION: return "no connection";
    case SSH_FX_CONNECTION_LOST: return "connection lost";
    case SSH_FX_OP_UNSUPPORTED: return "operation unsupported";
    case SSH_FX_INVALID_HANDLE: return "invalid handle";
    case SSH_FX_NO_SUCH_PATH: return "no such path";
    case SSH_FX_FILE_ALREADY_EXISTS: return "file already exists";
    case SSH_FX_WRITE_PROTECT: return "write protect";
    case SSH_FX_NO_MEDIA: return "no media";
    default:
        return "unknown status (" + std::to_string(fx) + ")";
    }
}

std::string sftp_audit_err_detail(uint32_t fx, uint32_t win32_error,
                                  const std::string& detail) {
    if (!detail.empty()) return detail;
    if (win32_error != 0) {
        // System-message table text; fall back to the bare code when the
        // table cannot answer (same resilience budget as the audit writer).
        wchar_t buf[512] = {};
        const DWORD n = FormatMessageW(
            FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, win32_error, 0, buf,
            static_cast<DWORD>((sizeof(buf) / sizeof(buf[0])) - 1), nullptr);
        std::string msg;
        if (n > 0) {
            DWORD end = n;
            while (end > 0 && (buf[end - 1] == L'\r' || buf[end - 1] == L'\n'))
                --end;
            msg = wide_to_utf8(std::wstring(buf, end));
        }
        if (msg.empty())
            return "win32 error " + std::to_string(win32_error);
        return msg + " (win32 " + std::to_string(win32_error) + ")";
    }
    // OK and EOF are normal conditions: no error text.
    if (fx == SSH_FX_OK || fx == SSH_FX_EOF) return "";
    return sftp_fx_name(fx);
}

DirEnumerator::DirEnumerator(std::wstring dir) {
    std::wstring pattern = std::move(dir);
    // Accept both separator styles: clients may send "C:/" (forward-slash
    // paths are legal in SFTP requests); Win32 normalizes the mix either way.
    if (pattern.empty() ||
        (pattern.back() != L'\\' && pattern.back() != L'/')) {
        pattern += L'\\';
    }
    pattern += L'*';
    WIN32_FIND_DATAW first{};
    const HANDLE handle = FindFirstFileW(pattern.c_str(), &first);
    if (handle == INVALID_HANDLE_VALUE) {
        open_failed_ = true;
        open_err_ = GetLastError();
        return;
    }
    find_ = handle;
    // Win32 enumeration includes "." and ".." (empirically verified on this
    // host); skip them. The names are reserved, so no real entry collides
    // with the filter.
    while (std::wcscmp(first.cFileName, L".") == 0 ||
           std::wcscmp(first.cFileName, L"..") == 0) {
        WIN32_FIND_DATAW next{};
        if (!FindNextFileW(handle, &next)) {
            const DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_FILES) {
                exhausted_ = true;  // empty directory: EOF on the first READDIR
            } else {
                err_ = err;  // the first next_batch re-fails and reports it
            }
            return;
        }
        first = next;
    }
    pending_.name = wide_to_utf8(first.cFileName);
    pending_.info = sftp_entry_info_from_win32(
        first.dwFileAttributes, first.nFileSizeHigh, first.nFileSizeLow,
        first.ftLastWriteTime.dwHighDateTime, first.ftLastWriteTime.dwLowDateTime,
        first.ftLastAccessTime.dwHighDateTime, first.ftLastAccessTime.dwLowDateTime);
    pending_valid_ = true;
}

DirEnumerator::~DirEnumerator() { close(); }

bool DirEnumerator::open_failed() const { return open_failed_; }
uint32_t DirEnumerator::open_error() const { return open_err_; }
bool DirEnumerator::exhausted() const { return exhausted_; }
uint32_t DirEnumerator::error_code() const { return err_; }

bool DirEnumerator::next_batch(std::vector<SftpDirEntry>& out, size_t max) {
    if (open_failed_) {
        err_ = open_err_;
        return false;
    }
    if (find_ == nullptr) return false;  // closed
    while (out.size() < max) {
        if (pending_valid_) {
            out.push_back(std::move(pending_));
            pending_valid_ = false;
            continue;
        }
        if (exhausted_) return true;
        WIN32_FIND_DATAW data{};
        if (!FindNextFileW(reinterpret_cast<HANDLE>(find_), &data)) {
            const DWORD err = GetLastError();
            if (err == ERROR_NO_MORE_FILES) {
                exhausted_ = true;
                return true;
            }
            err_ = err;
            return false;
        }
        if (std::wcscmp(data.cFileName, L".") == 0 ||
            std::wcscmp(data.cFileName, L"..") == 0) {
            continue;  // enumeration artifact; never surfaces to SFTP
        }
        out.push_back(SftpDirEntry{
            wide_to_utf8(data.cFileName),
            sftp_entry_info_from_win32(
                data.dwFileAttributes, data.nFileSizeHigh, data.nFileSizeLow,
                data.ftLastWriteTime.dwHighDateTime,
                data.ftLastWriteTime.dwLowDateTime,
                data.ftLastAccessTime.dwHighDateTime,
                data.ftLastAccessTime.dwLowDateTime)});
    }
    return true;
}

void DirEnumerator::close() {
    if (find_ != nullptr) {
        FindClose(reinterpret_cast<HANDLE>(find_));
        find_ = nullptr;
    }
}

// Task 7 S7.2: SSH_FXP_OPEN pflags -> CreateFileW parameters. Mirrors the
// vendor sample's process_open ladder (buildtree sftpserver.c:1135-1161):
// neither access bit -> FAILURE "Flag error"; APPEND/CREAT/TRUNC accumulate
// only inside the WRITE branch; a READ-only open ignores them (O_RDONLY).
// Deviations (documented in sftp_ops.h): EXCL honoured (CREATE_NEW), TEXT
// accepted-and-ignored, unknown bits ignored.
SftpOpenPlan sftp_open_plan(uint32_t flags) {
    SftpOpenPlan plan;
    const bool want_read = (flags & SSH_FXF_READ) != 0;
    const bool want_write = (flags & SSH_FXF_WRITE) != 0;
    if (!want_read && !want_write) {
        plan.fx = SSH_FX_FAILURE;
        plan.message = "Flag error";
        return plan;
    }
    uint32_t access = want_read ? GENERIC_READ : 0u;
    uint32_t creation = OPEN_EXISTING;
    if (want_write) {
        access |= GENERIC_WRITE;
        const bool creat = (flags & SSH_FXF_CREAT) != 0;
        const bool trunc = (flags & SSH_FXF_TRUNC) != 0;
        const bool excl = (flags & SSH_FXF_EXCL) != 0;
        if ((flags & SSH_FXF_APPEND) != 0) {
            access |= FILE_APPEND_DATA;
            plan.append = true;
        }
        if (creat) {
            // EXCL wins over TRUNC: CREATE_NEW never truncates. The vendor
            // sample ignores EXCL entirely; honouring it is deliberate.
            creation =
                excl ? CREATE_NEW : (trunc ? CREATE_ALWAYS : OPEN_ALWAYS);
        } else if (trunc) {
            creation = TRUNCATE_EXISTING;
        }
    }
    plan.ok = true;
    plan.access = access;
    plan.creation = creation;
    return plan;
}

}  // namespace psshd