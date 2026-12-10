#include "bridge.h"
#include "util.h"

#include <windows.h>

#include <cctype>
#include <cstdio>
#include <cstring>
#include <vector>

namespace psshd {

static const wchar_t* kPowershell = L"powershell.exe";

// PATH is not trustworthy for service processes (some environments strip it);
// locate powershell.exe explicitly, fall back to the bare name.
static std::wstring resolve_powershell() {
    wchar_t root[MAX_PATH] = {0};
    if (GetWindowsDirectoryW(root, MAX_PATH) > 0) {
        std::wstring candidate =
            std::wstring(root) + L"\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
        if (GetFileAttributesW(candidate.c_str()) != INVALID_FILE_ATTRIBUTES) return candidate;
    }
    return kPowershell;
}

// control-mcp wraps shell commands with a cmd.exe-style sentinel
// ("echo CTL_MCP_<id>_END%errorlevel%"). PowerShell prints %errorlevel%
// literally, so the client's completion marker never resolves. Rewrite that
// one shape into PowerShell so the marker comes back with the real exit code.
std::string translate_shell_line(const std::string& line) {
    const std::string prefix = "echo ";
    const std::string suffix = "%errorlevel%";
    if (line.size() > prefix.size() + suffix.size() &&
        line.compare(0, prefix.size(), prefix) == 0 &&
        line.compare(line.size() - suffix.size(), suffix.size(), suffix) == 0) {
        std::string token = line.substr(prefix.size(), line.size() - prefix.size() - suffix.size());
        const std::string marker = "_END";
        if (token.find(marker) != std::string::npos) {
            // single quotes inside the token must be doubled ('' in PowerShell)
            // or they terminate the literal and break the parse
            std::string escaped;
            escaped.reserve(token.size() + 8);
            for (char ch : token) {
                if (ch == '\'') escaped += "''";
                else escaped.push_back(ch);
            }
            // [int]$null is 0, so the marker always carries a numeric code
            return "Write-Output ('" + escaped + "' + [int]$LASTEXITCODE)\n";
        }
    }
    return line + "\n";
}

static bool make_pipe(HANDLE& read_end, HANDLE& write_end) {
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    if (!CreatePipe(&read_end, &write_end, &sa, 0)) return false;
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);
    return true;
}

static std::string read_all_available(HANDLE h) {
    // Non-blocking-ish drain: ReadFile on an anonymous pipe blocks, so callers
    // only invoke this from a dedicated thread or after wait.
    char buf[4096];
    DWORD got = 0;
    std::string out;
    if (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) out.assign(buf, got);
    return out;
}

// PS 5.1 serializes error records as CLIXML when stderr is a redirected pipe.
// Clients should not have to read XML, so flatten the error records back to
// plain lines. Anything that is not CLIXML passes through untouched.
static std::string decode_ps_escapes(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size();) {
        if (in.compare(i, 2, "_x") == 0 && i + 6 <= in.size() &&
            std::isxdigit(static_cast<unsigned char>(in[i + 2])) &&
            std::isxdigit(static_cast<unsigned char>(in[i + 3])) &&
            std::isxdigit(static_cast<unsigned char>(in[i + 4])) &&
            std::isxdigit(static_cast<unsigned char>(in[i + 5]))) {
            unsigned cp = 0;
            for (int k = 2; k < 6; ++k) {
                char c = in[i + k];
                cp = cp * 16 + (c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
            }
            const size_t esc_len =
                6 + (i + 6 < in.size() && in[i + 6] == '_' ? 1 : 0);
            if (cp > 0 && cp < 128) {
                out.push_back(static_cast<char>(cp));
            } else if (cp >= 0xD800 && cp <= 0xDBFF) {
                // F10: high surrogate. PowerShell escapes non-BMP code points
                // as a UTF-16 pair, so look ahead for the low-surrogate
                // escape and join them into one 4-byte UTF-8 sequence. An
                // unpaired high has no faithful single character — drop it.
                size_t j = i + esc_len;
                bool paired = false;
                unsigned lo = 0;
                if (j + 6 <= in.size() && in.compare(j, 2, "_x") == 0 &&
                    std::isxdigit(static_cast<unsigned char>(in[j + 2])) &&
                    std::isxdigit(static_cast<unsigned char>(in[j + 3])) &&
                    std::isxdigit(static_cast<unsigned char>(in[j + 4])) &&
                    std::isxdigit(static_cast<unsigned char>(in[j + 5]))) {
                    unsigned v = 0;
                    for (int k = 2; k < 6; ++k) {
                        char c = in[j + k];
                        v = v * 16 + (c <= '9' ? c - '0' : (c | 32) - 'a' + 10);
                    }
                    if (v >= 0xDC00 && v <= 0xDFFF) {
                        lo = v;
                        paired = true;
                        j += 6 + (j + 6 < in.size() && in[j + 6] == '_' ? 1 : 0);
                    }
                }
                if (paired) {
                    const unsigned cp4 =
                        0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                    out.push_back(static_cast<char>(0xF0 | (cp4 >> 18)));
                    out.push_back(static_cast<char>(0x80 | ((cp4 >> 12) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | ((cp4 >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (cp4 & 0x3F)));
                    i = j;
                    continue;
                }
                // unpaired high: fall through and consume the escape
            } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
                // lone low surrogate: drop (no high to pair with)
            } else if (cp < 0x10000) {
                // UTF-8 encode (1-3 bytes; 4-byte code points arrive as pairs)
                if (cp < 0x80) {
                    out.push_back(static_cast<char>(cp));
                } else if (cp < 0x800) {
                    out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                } else {
                    out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
                    out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
                    out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
                }
            }
            i += esc_len;
            continue;
        }
        if (in.compare(i, 5, "&amp;") == 0) { out.push_back('&'); i += 5; continue; }
        if (in.compare(i, 4, "&lt;") == 0) { out.push_back('<'); i += 4; continue; }
        if (in.compare(i, 4, "&gt;") == 0) { out.push_back('>'); i += 4; continue; }
        if (in.compare(i, 6, "&quot;") == 0) { out.push_back('"'); i += 6; continue; }
        if (in.compare(i, 6, "&apos;") == 0) { out.push_back('\''); i += 6; continue; }
        out.push_back(in[i]);
        ++i;
    }
    return out;
}

std::string demangle_clixml(const std::string& in) {
    std::string out;
    if (in.find("<Objs ") != std::string::npos) {
        size_t pos = 0;
        while ((pos = in.find("<S S=\"Error\">", pos)) != std::string::npos) {
            size_t start = pos + 13;
            size_t end = in.find("</S>", start);
            if (end == std::string::npos) break;
            std::string frag = decode_ps_escapes(in.substr(start, end - start));
            while (!frag.empty() && (frag.back() == '\r' || frag.back() == '\n')) frag.pop_back();
            out += frag;
            out += "\r\n";
            pos = end;
        }
        if (out.empty()) out = in;
    } else {
        // plain-text error stream still carries PS's _xHHHH_ escape sequences
        out = decode_ps_escapes(in);
    }
    return out;
}

// ---- streaming decoder (shell stderr path) ---------------------------------
namespace {

const char* const kEntityPatterns[] = {"&amp;", "&lt;", "&gt;", "&quot;", "&apos;"};
const char* const kRecordOpen = "<S S=\"Error\">";
const char* const kRecordClose = "</S>";

// True for a (possibly incomplete) escape head: "_x" plus 0-4 hex digits.
// The full form is six chars with an optional seventh '_'; we hold the head
// until a seventh char resolves whether the '_' belongs to the escape.
bool is_partial_escape(const std::string& s) {
    if (s.size() < 2 || s.size() > 6) return false;
    if (s[0] != '_' || s[1] != 'x') return false;
    for (size_t i = 2; i < s.size(); ++i) {
        if (!std::isxdigit(static_cast<unsigned char>(s[i]))) return false;
    }
    return true;
}

// Number of trailing chars of s that could still grow into a multi-char
// sequence (escape, entity, or CLIXML marker) and must be held back;
// 0 means everything in s is safely decodable now.
size_t partial_tail(const std::string& s, bool in_record) {
    size_t max_k = s.size() < 13 ? s.size() : 13;
    for (size_t k = max_k; k >= 1; --k) {
        std::string suf = s.substr(s.size() - k);
        if (is_partial_escape(suf)) return k;
        for (const char* p : kEntityPatterns) {
            size_t plen = std::strlen(p);
            if (k < plen && suf.compare(0, k, p, 0, k) == 0) return k;
        }
        if (in_record) {
            size_t cl = std::strlen(kRecordClose);
            if (k < cl && suf.compare(0, k, kRecordClose, 0, k) == 0) return k;
        } else {
            size_t ol = std::strlen(kRecordOpen);
            if (k < ol && suf.compare(0, k, kRecordOpen, 0, k) == 0) return k;
        }
    }
    return 0;
}

} // namespace

std::string ShellStderrDecoder::feed(const std::string& chunk) {
    buf_ += chunk;
    std::string out;
    for (;;) {
        if (in_record_) {
            size_t q = buf_.find(kRecordClose);
            if (q == std::string::npos) return out; // hold the incomplete record
            std::string frag = decode_ps_escapes(buf_.substr(0, q));
            while (!frag.empty() && (frag.back() == '\r' || frag.back() == '\n')) frag.pop_back();
            out += frag + "\r\n";
            buf_.erase(0, q + std::strlen(kRecordClose));
            in_record_ = false;
            continue;
        }
        size_t p = buf_.find(kRecordOpen);
        if (p == std::string::npos) break;
        out += decode_ps_escapes(buf_.substr(0, p));
        buf_.erase(0, p + std::strlen(kRecordOpen));
        in_record_ = true;
    }
    // Emit everything that cannot be the head of a longer sequence.
    size_t hold = partial_tail(buf_, false);
    size_t emit = buf_.size() - hold;
    out += decode_ps_escapes(buf_.substr(0, emit));
    buf_.erase(0, emit);
    return out;
}

std::string ShellStderrDecoder::flush() {
    std::string out;
    if (!buf_.empty()) {
        // EOF: an incomplete escape/entity stays literal; an unterminated
        // CLIXML record is emitted as decoded text (its opener was consumed,
        // no closer ever came, so there is no structure left to strip).
        out = decode_ps_escapes(buf_);
        buf_.clear();
        in_record_ = false;
    }
    return out;
}

namespace {
// S3: visible in-stream marker appended once when a stream hits the cap.
// Must stay ASCII and stable: callers and tests match on its text.
constexpr char kExecTruncMarker[] =
    "\r\n[ps-sshd: output truncated at 16777216 bytes per stream; "
    "further bytes on this stream were dropped]\r\n";
} // namespace

ExecResult run_powershell_exec(const std::string& command, long long timeout_ms,
                               const std::atomic<bool>* abort_flag) {
    ExecResult result;
    // Force UTF-16 console encoding so captured bytes are unambiguous UTF-8
    // once powershell re-encodes: setup prefix is a plain statement separator.
    std::string script =
        "$ProgressPreference='SilentlyContinue'; "
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
        "[Console]::InputEncoding=[System.Text.Encoding]::UTF8; " +
        command;
    std::wstring encoded = utf8_to_wide(encoded_command(script));
    std::wstring args = L"\"";
    args += resolve_powershell();
    args += L"\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + encoded;

    HANDLE out_read = INVALID_HANDLE_VALUE, out_write = INVALID_HANDLE_VALUE;
    HANDLE err_read = INVALID_HANDLE_VALUE, err_write = INVALID_HANDLE_VALUE;
    HANDLE in_read = INVALID_HANDLE_VALUE, in_write = INVALID_HANDLE_VALUE;
    if (!make_pipe(out_read, out_write) || !make_pipe(err_read, err_write) || !make_pipe(in_read, in_write)) {
        return result; // started=false, exit -1
    }
    // stdin closed immediately: -EncodedCommand does not read it anyway.
    CloseHandle(in_read);

    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_write;
    si.hStdOutput = out_write;
    si.hStdError = err_write;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, const_cast<wchar_t*>(args.c_str()), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        char msg[128];
        std::snprintf(msg, sizeof(msg), "ps-sshd: CreateProcess(powershell) failed: %lu\n", GetLastError());
        std::fputs(msg, stderr);
        CloseHandle(out_read); CloseHandle(out_write);
        CloseHandle(err_read); CloseHandle(err_write);
        CloseHandle(in_write);
        return result;
    }
    CloseHandle(out_write); CloseHandle(err_write); CloseHandle(in_write);

    // Per-command job object (same pattern as PowerShellShell::start): when
    // this function returns — including timeout or abort — closing the handle
    // kills any grandchild that outlived powershell.exe and still holds a
    // pipe write end; otherwise the drain threads below never see EOF and
    // the joins hang (the F6 failure mode).
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) ||
        !AssignProcessToJobObject(job, pi.hProcess)) {
        DWORD job_err = GetLastError();
        if (job) CloseHandle(job);
        char msg[128];
        std::snprintf(msg, sizeof(msg), "ps-sshd: exec job object setup failed: %lu\n", job_err);
        std::fputs(msg, stderr);
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(out_read); CloseHandle(err_read); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        return result; // started stays false
    }

    result.started = true;

    // Drain both pipes concurrently: a process that fills the pipe buffer
    // before exiting would otherwise block on write while we wait for exit.
    // S3 (F3): each stream accumulates at most kExecStreamCapBytes; beyond
    // that the bytes are counted and dropped — the read continues so the
    // child never blocks on a full pipe — and one visible marker marks the
    // cut in-stream. Unbounded accumulation on a SYSTEM service was a
    // self-DoS amplifier (F3).
    // Cap pairing (cycle-2 INFO-2): control-mcp caps its exec capture at
    // 2 MiB (MAX_OUTPUT_BYTES in src/transports/ssh.ts) and discloses that
    // truncation. If either cap is ever raised above the other, control-mcp's
    // output parsers would not recognize kExecTruncMarker and could silently
    // under-report — check BOTH caps whenever touching either one.
    auto drain = [](HANDLE h, std::string* acc, bool* truncated, unsigned long long* dropped) {
        char buf[4096];
        for (;;) {
            DWORD got = 0;
            if (!ReadFile(h, buf, sizeof(buf), &got, nullptr) || got == 0) break;
            if (*truncated) {
                *dropped += got;
                continue;
            }
            const size_t room = kExecStreamCapBytes - acc->size();
            if (got <= room) {
                acc->append(buf, got);
                continue;
            }
            acc->append(buf, room);
            *truncated = true;
            *dropped += got - room;
            acc->append(kExecTruncMarker);
        }
    };
    std::string out_acc, err_acc;
    bool out_trunc = false, err_trunc = false;
    unsigned long long out_drop = 0, err_drop = 0;
    std::thread out_t(drain, out_read, &out_acc, &out_trunc, &out_drop);
    std::thread err_t(drain, err_read, &err_acc, &err_trunc, &err_drop);

    bool timed_out = false, aborted = false;
    ULONGLONG started_at = GetTickCount64();
    for (;;) {
        DWORD w = WaitForSingleObject(pi.hProcess, 200);
        if (w == WAIT_OBJECT_0) break;
        if (abort_flag && abort_flag->load()) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
            aborted = true;
            break;
        }
        if (GetTickCount64() - started_at >= static_cast<ULONGLONG>(timeout_ms)) {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 5000);
            timed_out = true;
            break;
        }
    }
    // Kill any tree members still alive (lingering grandchildren holding the
    // pipe write ends): the joins below need those handles closed to unblock.
    CloseHandle(job);
    out_t.join();
    err_t.join();
    result.timed_out = timed_out;
    result.aborted = aborted;
    result.stdout_truncated = out_trunc;
    result.stderr_truncated = err_trunc;
    result.stdout_dropped_bytes = out_drop;
    result.stderr_dropped_bytes = err_drop;
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    result.exit_code = (timed_out || aborted) ? -1 : static_cast<int>(code);
    result.stdout_text = std::move(out_acc);
    result.stderr_text = demangle_clixml(std::move(err_acc));
    CloseHandle(out_read); CloseHandle(err_read); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return result;
}

// ---- PowerShellShell --------------------------------------------------------

PowerShellShell::~PowerShellShell() { kill(); }

bool PowerShellShell::start(std::function<void(const std::string&)> on_stdout,
                            std::function<void(const std::string&)> on_stderr,
                            std::string& error,
                            const std::wstring& args_override) {
    HANDLE in_read = INVALID_HANDLE_VALUE, in_write = INVALID_HANDLE_VALUE;
    HANDLE out_read = INVALID_HANDLE_VALUE, out_write = INVALID_HANDLE_VALUE;
    HANDLE err_read = INVALID_HANDLE_VALUE, err_write = INVALID_HANDLE_VALUE;
    if (!make_pipe(in_read, in_write) || !make_pipe(out_read, out_write) || !make_pipe(err_read, err_write)) {
        error = "CreatePipe failed";
        return false;
    }
    // keep the stdin read end inheritable: powershell's host behaves only when
    // the handle it receives can also arrive via inheritance (matches .NET's
    // child-process setup, which is the only redirected-stdin config proven to
    // survive on this box)
    SetHandleInformation(in_read, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    STARTUPINFOW si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = in_read;
    si.hStdOutput = out_write;
    si.hStdError = err_write;
    PROCESS_INFORMATION pi{};
    // Plain redirected-stdio powershell: each line written to stdin is executed
    // in a persistent session state (variables survive), output flows to stdout.
    std::wstring args = args_override.empty() ? [] {
        std::wstring a = L"\"";
        a += resolve_powershell();
        a += L"\" -NoLogo -NoProfile -ExecutionPolicy Bypass";
        return a;
    }() : args_override;
    if (!CreateProcessW(nullptr, const_cast<wchar_t*>(args.c_str()), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        error = "CreateProcess failed";
        CloseHandle(in_read); CloseHandle(in_write);
        CloseHandle(out_read); CloseHandle(out_write);
        CloseHandle(err_read); CloseHandle(err_write);
        return false;
    }
    CloseHandle(in_read); CloseHandle(out_write); CloseHandle(err_write); CloseHandle(pi.hThread);

    // Per-session job object: everything this powershell tree spawns —
    // including grandchildren that inherited the stdout/stderr write ends —
    // is killed when the job handle closes (kill(), or destruction after a
    // natural exit). That is what unblocks the pump threads: without it a
    // lingering child keeps a pipe write end open, ReadFile never returns,
    // and the joins in kill() hang forever. Session-lifetime semantics: the
    // tree lives exactly as long as this object; nothing outlives the SSH
    // channel. ps-sshd itself runs inside the serve-level job; assigning an
    // already-jobbed process into a second job is permitted on Windows 8+.
    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION li{};
    li.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &li, sizeof(li)) ||
        !AssignProcessToJobObject(job, pi.hProcess)) {
        DWORD job_err = GetLastError();
        if (job) CloseHandle(job);
        TerminateProcess(pi.hProcess, 1);
        WaitForSingleObject(pi.hProcess, 5000);
        CloseHandle(pi.hProcess);
        CloseHandle(in_write); CloseHandle(out_read); CloseHandle(err_read);
        char msg[128];
        std::snprintf(msg, sizeof(msg), "job object setup failed (WinError %lu)", job_err);
        error = msg;
        return false;
    }

    process_ = pi.hProcess;
    job_ = job;
    stdin_write_ = in_write;
    stdout_read_ = out_read;
    stderr_read_ = err_read;
    out_thread_ = std::thread([this, on_stdout]() { pump(stdout_read_, on_stdout); });
    err_thread_ = std::thread([this, on_stderr]() { pump(stderr_read_, on_stderr); });
    error.clear();
    return true;
}

void PowerShellShell::pump(HANDLE h, std::function<void(const std::string&)> out) {
    char buf[4096];
    DWORD got = 0;
    while (ReadFile(h, buf, sizeof(buf), &got, nullptr) && got > 0) {
        out(std::string(buf, got));
    }
    DWORD code = 0;
    if (process_ && GetExitCodeProcess(process_, &code)) {
        exit_code_ = static_cast<int>(code);
    }
    exited_ = true;
}

bool PowerShellShell::write(const std::string& data) {
    if (stdin_write_ == INVALID_HANDLE_VALUE || data.empty()) return false;
    std::lock_guard<std::mutex> guard(stdin_mutex_);
    DWORD written = 0;
    bool ok = WriteFile(stdin_write_, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
           written == data.size();
    return ok;
}

void PowerShellShell::close_stdin() {
    std::lock_guard<std::mutex> guard(stdin_mutex_);
    if (stdin_write_ != INVALID_HANDLE_VALUE) {
        CloseHandle(stdin_write_);
        stdin_write_ = INVALID_HANDLE_VALUE;
    }
}

bool PowerShellShell::exited() const { return exited_.load(); }
int PowerShellShell::exit_code() const { return exit_code_; }

void PowerShellShell::kill() {
    // The reap path (channel close) and the shell worker can both reach kill();
    // serializing makes the double call safe (handles nulled under the lock).
    std::lock_guard<std::mutex> guard(kill_mutex_);
    // Close the job handle FIRST: JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE kills the
    // whole powershell tree — including grandchildren still holding the pipe
    // write ends — so the pump ReadFiles below hit EOF and the joins complete.
    // Terminating the direct child is belt-and-braces. (Without the job, a
    // lingering child keeps the pipe open and the joins hang forever: the F7
    // failure mode.)
    if (job_ != INVALID_HANDLE_VALUE) {
        CloseHandle(job_);
        job_ = INVALID_HANDLE_VALUE;
    }
    if (process_) TerminateProcess(process_, 1);
    close_stdin();
    // The pump threads capture `this`; joining here is what makes destruction
    // safe. Terminating the child closes the pipes, so ReadFile unblocks.
    if (out_thread_.joinable()) out_thread_.join();
    if (err_thread_.joinable()) err_thread_.join();
    // Handles closed exactly once here (kill() may run twice: explicit call
    // and destructor). The pumps are joined above, so nothing reads them
    // afterwards; exiting thread also stops referencing them.
    if (process_) { CloseHandle(process_); process_ = nullptr; }
    if (stdout_read_ != INVALID_HANDLE_VALUE) { CloseHandle(stdout_read_); stdout_read_ = INVALID_HANDLE_VALUE; }
    if (stderr_read_ != INVALID_HANDLE_VALUE) { CloseHandle(stderr_read_); stderr_read_ = INVALID_HANDLE_VALUE; }
}

} // namespace psshd