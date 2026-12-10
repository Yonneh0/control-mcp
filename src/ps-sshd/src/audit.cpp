#include "audit.h"

#include "util.h"

#include <windows.h>

#include <cstdio>
#include <ctime>
#include <mutex>

namespace psshd {

namespace {
// One process-wide mutex: every audit write serializes, so the size check +
// rename + append below cannot interleave between sessions/channels.
std::mutex g_audit_mutex;
constexpr long long kAuditRotateBytes = 10LL * 1024 * 1024;
} // namespace

static std::string json_escape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned char>(c));
                    out += buf;
                } else {
                    out.push_back(c);
                }
        }
    }
    return out;
}

std::string audit_format_line(const std::string& ts_iso, const std::string& event, const AuditFields& fields) {
    std::string line = "{\"ts\":\"" + json_escape(ts_iso) + "\",\"event\":\"" + json_escape(event) + "\"";
    for (const auto& kv : fields) {
        line += ",\"" + json_escape(kv.first) + "\":\"" + json_escape(kv.second) + "\"";
    }
    line += "}\n";
    return line;
}

std::vector<AuditFields> exec_truncation_audit_lines(bool stdout_truncated, unsigned long long stdout_dropped,
                                                     bool stderr_truncated, unsigned long long stderr_dropped,
                                                     unsigned long long cap_bytes) {
    std::vector<AuditFields> lines;
    const std::string cap = std::to_string(cap_bytes);
    if (stdout_truncated) {
        lines.push_back({{"stream", "stdout"},
                         {"dropped_bytes", std::to_string(stdout_dropped)},
                         {"cap_bytes", cap}});
    }
    if (stderr_truncated) {
        lines.push_back({{"stream", "stderr"},
                         {"dropped_bytes", std::to_string(stderr_dropped)},
                         {"cap_bytes", cap}});
    }
    return lines;
}

bool audit_append(const std::string& path, const std::string& event, const AuditFields& fields) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char ts[40];
    std::snprintf(ts, sizeof(ts), "%04d-%02d-%02dT%02d:%02d:%02d", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);
    std::string line = audit_format_line(ts, event, fields);
    std::lock_guard<std::mutex> guard(g_audit_mutex);
    // Rotate at 10 MiB: single generation, a previous .old is overwritten.
    // F13: rotation is best-effort. If the rename fails (e.g. .old held
    // open by another process), retry once, then PROCEED with the append —
    // fail-close would kill the audit trail, which the lead ruled out.
    // One loud line per process so the condition is visible without spam.
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(utf8_to_wide(path).c_str(), GetFileExInfoStandard, &fad)) {
        ULARGE_INTEGER size{};
        size.LowPart = fad.nFileSizeLow;
        size.HighPart = fad.nFileSizeHigh;
        if (static_cast<long long>(size.QuadPart) >= kAuditRotateBytes) {
            if (!MoveFileExW(utf8_to_wide(path).c_str(),
                             utf8_to_wide(path + ".old").c_str(),
                             MOVEFILE_REPLACE_EXISTING) &&
                !MoveFileExW(utf8_to_wide(path).c_str(),
                             utf8_to_wide(path + ".old").c_str(),
                             MOVEFILE_REPLACE_EXISTING)) {
                static bool rotation_warned = false;
                if (!rotation_warned) {
                    rotation_warned = true;
                    const DWORD err = GetLastError();
                    std::fprintf(stderr,
                                 "[ps-sshd] audit rotation failed (%lu); "
                                 "continuing to append past the 10 MiB bound\n",
                                 err);
                    OutputDebugStringA(
                        "[ps-sshd] audit rotation failed; appending past bound\n");
                }
            }
        }
    }
    FILE* f = nullptr;
    bool ok = false;
    if (fopen_s(&f, path.c_str(), "ab") == 0 && f) {
        std::size_t wrote = fwrite(line.data(), 1, line.size(), f);
        fclose(f);
        ok = wrote == line.size();
    }
    if (!ok) {
        // F8-3: one loud line per process (mirrors rotation_warned above) so a
        // disk-full or ACL denial cannot silently stop the audit trail. The
        // session is never failed on an audit write (audit.h contract);
        // callers that care still get the bool.
        static bool append_warned = false;
        if (!append_warned) {
            append_warned = true;
            std::fprintf(stderr,
                         "[ps-sshd] audit append failed for %s; the audit trail "
                         "may be incomplete\n",
                         path.c_str());
            OutputDebugStringA("[ps-sshd] audit append failed; trail may be incomplete\n");
        }
    }
    return ok;
}

} // namespace psshd