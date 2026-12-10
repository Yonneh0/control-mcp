// The PowerShell bridge: spawn powershell.exe with piped stdio, pump bytes
// both ways, report the real exit code. Lives apart from libssh so the risky
// Win32 plumbing is testable and reviewable on its own.
#pragma once

#include <string>
#include <deque>
#include <mutex>
#include <condition_variable>
#include <functional>
#include <atomic>
#include <thread>

#include <windows.h>

namespace psshd {

// S3 (audit cycle 1, F3): per-stream accumulation cap for run_powershell_exec.
// This service runs as SYSTEM; an unbounded exec that grows output forever is
// a self-DoS amplifier. Each of stdout/stderr may accumulate this many bytes;
// beyond it the remainder is counted and dropped (the drain keeps reading so
// the child never blocks on a full pipe) and one visible marker marks the cut
// in-stream. The caller audits the loss (exec_output_truncated). Per-stream,
// not combined: a command legitimately verbose on one stream must not have the
// other stream's data dropped because of it.
inline constexpr size_t kExecStreamCapBytes = 16ull * 1024 * 1024;

struct ExecResult {
    int exit_code = -1;
    bool timed_out = false;
    bool aborted = false; // client went away; process was terminated
    bool started = false;
    std::string stdout_text;
    std::string stderr_text;
    // Truncation state (S3). The exit code is NEVER affected by truncation:
    // the command ran to its real status; only the captured text is bounded.
    bool stdout_truncated = false;
    bool stderr_truncated = false;
    unsigned long long stdout_dropped_bytes = 0;
    unsigned long long stderr_dropped_bytes = 0;
};

// Runs `powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass
// -EncodedCommand <b64(utf16le)>`; stdout+stderr captured; killed at timeout_ms
// with timed_out=true and exit_code=-1 (caller reports 124 + notice, never a
// silent success). abort_flag, when set, terminates the child promptly.
ExecResult run_powershell_exec(const std::string& command, long long timeout_ms,
                               const std::atomic<bool>* abort_flag = nullptr);

// Interactive-ish shell: process with piped stdio kept open. Output arrives via
// on_stdout/on_stderr as it is produced; stdin is written with write().
class PowerShellShell {
public:
    ~PowerShellShell();
    bool start(std::function<void(const std::string&)> on_stdout,
               std::function<void(const std::string&)> on_stderr,
               std::string& error,
               const std::wstring& args_override = L"");
    bool write(const std::string& data);
    void close_stdin();
    // True once the process exited; exit_code() valid then.
    bool exited() const;
    int exit_code() const;
    void kill();

private:
    void pump(HANDLE h, std::function<void(const std::string&)> out);
    HANDLE process_ = nullptr;
    // Per-session job object (JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE): closing it
    // kills the whole powershell tree, including grandchildren that inherited
    // the pipe write ends. Owned here; closed in kill().
    HANDLE job_ = INVALID_HANDLE_VALUE;
    HANDLE stdin_write_ = INVALID_HANDLE_VALUE;
    HANDLE stdout_read_ = INVALID_HANDLE_VALUE;
    HANDLE stderr_read_ = INVALID_HANDLE_VALUE;
    std::thread out_thread_, err_thread_;
    std::atomic<bool> exited_{false};
    std::atomic<int> exit_code_{-1};
    std::mutex stdin_mutex_;
    // Serializes kill() (reap path and worker path can race; double-CloseHandle
    // on the job/process handles would be undefined).
    std::mutex kill_mutex_;
};

// Rewrite control-mcp's cmd.exe-style completion sentinel ("echo <token>%errorlevel%")
// into the equivalent PowerShell line so the marker comes back with the real
// exit code; any other line passes through with a newline appended.
std::string translate_shell_line(const std::string& line);

// ---- PS 5.1 stderr decoding -------------------------------------------------
// Whole-buffer form (exec path): flattens CLIXML error records and _xHHHH_
// escapes / XML entities.
std::string demangle_clixml(const std::string& in);

// Stream form (shell stderr path): feed() takes arbitrary chunks and returns
// the decodable output now. A trailing fragment that could still grow into an
// escape, entity, or CLIXML marker is held back internally until the next
// feed() resolves it; flush() emits whatever remains at EOF (incomplete
// escapes stay literal).
class ShellStderrDecoder {
public:
    std::string feed(const std::string& chunk);
    std::string flush();

private:
    std::string buf_;
    bool in_record_ = false; // inside <S S="Error"> ... </S>
};

} // namespace psshd