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

// PS-SSHD-Loud: headless visibility for audit-write failures.
//
// stderr + OutputDebugStringA reach NOBODY under the deployed configuration:
// the process runs as a Task Scheduler SYSTEM task with no console and no
// debugger attached, so fprintf(stderr,...) goes nowhere and the crash filter
// at server.cpp:52-54 already gives up on an invalid stderr handle for exactly
// this reason. A failure nobody can see is not a failure that was handled.
// Two additional channels, both best-effort and both one-shot per process:
//
//   1. Windows Application event log, source "ps-sshd" (event ID 100,
//      ERROR level). This is what a Windows service would do, and it works
//      as SYSTEM: RegisterEventSourceW creates the source key on first use
//      when the caller has the rights (SYSTEM does). If registration fails
//      (e.g. an unprivileged dev run), fall through silently to the sentinel.
//   2. A sentinel file next to the audit log ("audit-failure.flag"). It needs
//      no registration and survives a broken event-log path. If the disk is
//      so full that even the sentinel cannot be written, only the stderr
//      attempt remains — and that is invisible headless. Stated, not hidden.
//
// Called only from inside audit_append's lock (never re-enters the audit
// path). UNCOMPILED here — no toolchain in this environment; the API usage
// is the orthodox RegisterEventSourceW/ReportEventW/CloseEventLog trio and
// must be verified at the first real build.
// One Application-event-log entry, best effort. Shared by the audit-failure
// path below and the exported report_startup_failure (cmd_serve startup
// failures). Returns whether the write was attempted successfully; false
// covers registration failure AND ReportEventW failure.
bool write_event_log_entry(const std::string& message) {
    HANDLE src = RegisterEventSourceW(nullptr, L"ps-sshd");
    if (src == nullptr) return false;
    const std::wstring msg = utf8_to_wide(message);
    const wchar_t* strings[1] = {msg.c_str()};
    // ReportEventW argument order (winbase.h; Microsoft Learn "ReportEventW
    // (winbase.h)"): (hEventLog, wType, wCategory, dwEventID, lpUserSid,
    // wNumStrings, dwDataSize, lpStrings, lpRawData). dwDataSize = 0 — no
    // raw data block — so NULL lpRawData is valid; the message array goes in
    // lpStrings.
    const BOOL ok = ReportEventW(src, EVENTLOG_ERROR_TYPE, 0, 100, nullptr, 1, 0, strings, nullptr);
    CloseEventLog(src);
    return ok != 0;
}

void report_audit_failure(const std::string& audit_path, const char* what, DWORD err) {
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char ts[40];
    std::snprintf(ts, sizeof(ts), "%04d-%02d-%02dT%02d:%02d:%02d", st.wYear, st.wMonth, st.wDay,
                  st.wHour, st.wMinute, st.wSecond);
    // `err` is the last error captured at report time, if any — NOT
    // necessarily the cause of the failure (on the wrote != line.size() path
    // it may legitimately be 0), so the wording says "at report time" rather
    // than implying causation.
    const bool event_ok = write_event_log_entry(std::string("[ps-sshd] audit ") + what + " at " + ts +
                                                " (last error at report time, if any: " + std::to_string(err) +
                                                "); the audit trail may be incomplete");
    // Sentinel next to the audit log (same directory derivation as the log
    // itself, whatever that resolves to at runtime). The dir.empty() fallback
    // is defensive only, documented rather than defended: audit_path is
    // join_path(state_dir, "audit.log") and state_dir is always absolute —
    // the default is ProgramData\ps-sshd, and a relative --state-dir is
    // refused in config.cpp (is_absolute_path check) — so a separator is
    // always present. If that invariant ever broke, the sentinel would land
    // in the CWD; the log path is still printed inside it.
    std::string dir = audit_path;
    const size_t slash = dir.find_last_of("\\/");
    if (slash != std::string::npos) dir.erase(slash);
    const std::string sentinel = (dir.empty() ? std::string() : dir + "\\") + "audit-failure.flag";
    FILE* f = nullptr;
    if (fopen_s(&f, sentinel.c_str(), "w") == 0 && f) {
        std::fprintf(f,
                     "ps-sshd audit failure sentinel\n"
                     "what: %s\n"
                     "audit log: %s\n"
                     "Last error at report time, if any: %lu\n"
                     "event log write: %s\n"
                     "The audit trail may be incomplete. This file is the\n"
                     "headless-visible signal; delete it only after diagnosing.\n",
                     what, audit_path.c_str(), static_cast<unsigned long>(err), event_ok ? "ok" : "failed");
        std::fclose(f);
    }
}
} // namespace

void report_startup_failure(const std::string& message) {
    // Surface a startup failure that would otherwise only reach stderr in the
    // Application event log (source "ps-sshd", event ID 100). Command
    // composition (GetLastError text, paths) belongs to the caller; the
    // process prefix is added here. Declared in audit.h for cmd_serve.
    write_event_log_entry("[ps-sshd] " + message);
}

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
                    // Headless channels (event log + sentinel) — the two lines
                    // above are invisible in the deployed Task Scheduler
                    // configuration (PS-SSHD-Loud).
                    report_audit_failure(path, "rotation failed", err);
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
        // F8-3 + PS-SSHD-Loud: one warning per process. The stderr /
        // OutputDebugStringA lines are interactively visible ONLY — under the
        // deployed Task Scheduler SYSTEM configuration there is no console and
        // no debugger, so they go nowhere (server.cpp:52-54's crash filter
        // gives up on an invalid stderr handle for exactly this reason).
        // Headless observability therefore comes from report_audit_failure():
        // Application event log (source "ps-sshd") + a sentinel file next to
        // the audit log. The session is still never failed on an audit write
        // (audit.h contract); callers that care still get the bool.
        static bool append_warned = false;
        if (!append_warned) {
            append_warned = true;
            const DWORD err = GetLastError();
            std::fprintf(stderr,
                         "[ps-sshd] audit append failed for %s; the audit trail "
                         "may be incomplete\n",
                         path.c_str());
            OutputDebugStringA("[ps-sshd] audit append failed; trail may be incomplete\n");
            report_audit_failure(path, "append failed", err);
        }
    }
    return ok;
}

} // namespace psshd
