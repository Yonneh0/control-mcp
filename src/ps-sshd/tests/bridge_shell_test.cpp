// Standalone reproduction for the persistent-shell path, without SSH in the
// loop: start a PowerShellShell, feed it one command, print what arrives.
// Usage: bridge_shell_test [variant]
//   variant ""      - current wiring (stdin pipe kept open by us)
//   variant "input" - also write a command line immediately
//   variant "hang"  - F6/F7 regression: grandchild holds the stdout pipe,
//                     kill() must still complete fast and leave no survivors
#include <atomic>
#include <chrono>
#include <cstdio>
#include <string>
#include <thread>
#include <vector>

#include "bridge.h"
#include <TlHelp32.h>

int main(int argc, char** argv) {
    std::string variant = argc > 1 ? argv[1] : "";
    // Process-snapshot helpers (toolhelp): used by the hang variant to prove
    // that every powershell in the tree - including the shell's own - is gone
    // after kill().
    auto snapshot = [](const wchar_t* name) {
        std::vector<DWORD> pids;
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return pids;
        PROCESSENTRY32W pe{sizeof(pe)};
        if (Process32FirstW(snap, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, name) == 0) pids.push_back(pe.th32ProcessID);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        return pids;
    };
    auto newly = [](const std::vector<DWORD>& now, const std::vector<DWORD>& before) {
        std::vector<DWORD> out;
        for (DWORD pid : now) {
            bool seen = false;
            for (DWORD old : before) if (pid == old) { seen = true; break; }
            if (!seen) out.push_back(pid);
        }
        return out;
    };
    auto alive = [](DWORD pid) {
        HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!h) return false;
        DWORD code = 0;
        BOOL ok = GetExitCodeProcess(h, &code);
        CloseHandle(h);
        return ok && code == STILL_ACTIVE;
    };
    std::vector<DWORD> pre_all_ps = snapshot(L"powershell.exe");
    psshd::PowerShellShell shell;
    std::string out, err;
    {
        std::mutex m;
        std::string* o = &out;
        std::string* e = &err;
        std::lock_guard<std::mutex> g(m);
        (void)o; (void)e;
    }
    std::string captured_out, captured_err;
    std::mutex cap_mutex;
    std::string start_err;
    std::wstring override_args;
    if (variant == "probe") {
        override_args = L"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile -Command \"Write-Output ('redir=' + [Console]::IsInputRedirected)\"";
    } else if (variant == "probe2") {
        override_args = L"\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" -NoLogo -NoProfile -Command \"$l=[Console]::ReadLine(); Write-Output ('got=' + $l)\"";
    }
    bool ok = shell.start(
        [&](const std::string& s) { std::lock_guard<std::mutex> g(cap_mutex); captured_out += s; },
        [&](const std::string& s) { std::lock_guard<std::mutex> g(cap_mutex); captured_err += s; },
        start_err, override_args);
    std::printf("start ok=%d err=%s\n", ok ? 1 : 0, start_err.c_str());
    if (!ok) return 1;
    if (variant == "hang") {
        // The command below spawns cmd+ping, which inherit the stdout pipe
        // write end and hold it for ~60s. kill() must still complete promptly
        // (the per-session job object kills the whole tree on handle close),
        // and no spawned process may survive it - including the shell's own
        // powershell, identified as the powershell started since before
        // shell.start() (pre_all_ps).
        std::vector<DWORD> shell_ps = newly(snapshot(L"powershell.exe"), pre_all_ps);
        std::printf("shell powershell pids since test start: %zu\n", shell_ps.size());
        std::vector<DWORD> pre_cmd = snapshot(L"cmd.exe");
        std::vector<DWORD> pre_ping = snapshot(L"ping.exe");
        std::vector<DWORD> pre_ps = snapshot(L"powershell.exe");
        // Production configuration check: cmd_serve puts the server in a
        // serve-level job; the shell's job assignment must therefore be a
        // NESTED-job assignment (allowed on Windows 8+). Nest this test
        // process in a serve-level job of its own so the assignment below is
        // exercised exactly as in production. The handle is deliberately kept
        // open until process exit (closing it would kill the test itself).
        HANDLE serve_job = CreateJobObjectW(nullptr, nullptr);
        if (serve_job) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION sli{};
            sli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            SetInformationJobObject(serve_job, JobObjectExtendedLimitInformation, &sli, sizeof(sli));
            if (!AssignProcessToJobObject(serve_job, GetCurrentProcess())) {
                std::printf("hang variant: cannot nest test process in a serve job (err %lu)\n",
                            GetLastError());
                CloseHandle(serve_job);
                return 1;
            }
            std::printf("nested-job setup: test process assigned to serve job ok\n");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1500)); // shell warm-up
        shell.write("cmd /c ping -n 60 127.0.0.1\r\n");
        std::this_thread::sleep_for(std::chrono::milliseconds(2500)); // let the chain start
        std::vector<DWORD> new_cmd = newly(snapshot(L"cmd.exe"), pre_cmd);
        std::vector<DWORD> new_ping = newly(snapshot(L"ping.exe"), pre_ping);
        std::vector<DWORD> new_ps = newly(snapshot(L"powershell.exe"), pre_ps);
        std::printf("spawned: cmd=%zu ping=%zu powershell=%zu\n",
                    new_cmd.size(), new_ping.size(), new_ps.size());
        if (new_cmd.empty() || new_ping.empty()) {
            std::printf("hang variant: FAIL (grandchild chain did not start)\n");
            return 1;
        }
        auto t0 = std::chrono::steady_clock::now();
        shell.kill();
        long long kill_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now() - t0).count();
        std::this_thread::sleep_for(std::chrono::milliseconds(1000)); // exit propagation grace
        std::vector<DWORD> survivors;
        auto check = [&](const std::vector<DWORD>& v) {
            for (DWORD pid : v) if (alive(pid)) survivors.push_back(pid);
        };
        check(shell_ps); check(new_cmd); check(new_ping); check(new_ps);
        bool ok_kill = kill_ms < 5000;
        bool ok_gone = survivors.empty();
        bool ok_shell_gone = !shell_ps.empty(); // the shell's own powershell must have been found and killed
        std::printf("hang variant: kill took %lld ms (limit 5000), survivors=%zu\n",
                    kill_ms, survivors.size());
        for (DWORD pid : survivors) std::printf("  survivor pid=%lu\n", pid);
        std::printf("hang variant: %s\n",
                    (ok_kill && ok_gone && ok_shell_gone) ? "PASS" : "FAIL");
        return (ok_kill && ok_gone && ok_shell_gone) ? 0 : 1;
    }
    if (variant == "input" || variant == "probe2") {
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        shell.write("Write-Output variant-hello\r\n");
    }
    for (int i = 0; i < 40 && !shell.exited(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(100));
    std::printf("exited=%d code=%d\n", shell.exited() ? 1 : 0, shell.exit_code());
    std::printf("stdout=[%s]\nstderr=[%s]\n", captured_out.c_str(), captured_err.c_str());
    return 0;
}