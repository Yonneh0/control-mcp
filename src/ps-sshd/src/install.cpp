#include "install.h"

#include "authz.h"
#include "util.h"

#include <windows.h>
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <shellapi.h>
#include <shlobj.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <set>
#include <string.h>
#include <string>
#include <vector>

#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "shell32.lib")

namespace psshd {

// ---------------------------------------------------------------- helpers ----
static std::string run_capture(const std::string& cmdline) {
    std::string out;
    HANDLE read_end = INVALID_HANDLE_VALUE, write_end = INVALID_HANDLE_VALUE;
    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    if (!CreatePipe(&read_end, &write_end, &sa, 0)) return out;
    SetHandleInformation(read_end, HANDLE_FLAG_INHERIT, 0);
    STARTUPINFOA si{sizeof(si)};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write_end;
    si.hStdError = write_end;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(nullptr, const_cast<char*>(cmdline.c_str()), nullptr, nullptr, TRUE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        CloseHandle(read_end);
        CloseHandle(write_end);
        return out;
    }
    CloseHandle(write_end);
    char buf[2048];
    DWORD got = 0;
    while (ReadFile(read_end, buf, sizeof(buf), &got, nullptr) && got > 0) out.append(buf, got);
    WaitForSingleObject(pi.hProcess, 30000);
    CloseHandle(read_end);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return out;
}

// Escape a string for use inside XML text content (minimal schema-safe set).
static std::string xml_escape(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (char c : in) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            default: out += c;
        }
    }
    return out;
}

static bool port_open(uint16_t port) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return false;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return false;
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    bool ok = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0;
    closesocket(s);
    WSACleanup();
    return ok;
}

static std::string task_command(const std::string& exe, uint16_t port) {
    return "\"" + exe + "\" serve --port " + std::to_string(port);
}

// Windows shows an interactive allow/deny prompt for every new listening
// binary. An sshd-class service answers that with a rule, not a dialog:
// created at install, removed at uninstall. Best effort - a missing rule
// degrades to "remote clients cannot connect", loopback keeps working.
// The rule name follows the task name so isolated installs (e2e) never
// touch the production rule.
static bool set_firewall_rule(bool add, const std::string& exe, const std::string& rule_name) {
    std::string out;
    if (add) {
        // netsh add always creates a new rule, so delete any prior rule of
        // this name first; repeated installs must not accumulate duplicates.
        run_capture("netsh advfirewall firewall delete rule name=\"" + rule_name + "\"");
        std::string cmd = "netsh advfirewall firewall add rule name=\"" + rule_name +
                          "\" dir=in action=allow enable=yes";
        if (!exe.empty()) cmd += " program=\"" + exe + "\"";
        out = run_capture(cmd);
    } else {
        // delete accepts ONLY the name filter: passing dir=/action=/enable=
        // makes netsh refuse ("'action' is not a valid argument") and the
        // rule would silently survive uninstall.
        out = run_capture("netsh advfirewall firewall delete rule name=\"" + rule_name + "\"");
    }
    return out.find("Ok.") != std::string::npos || out.find("ok.") != std::string::npos;
}

// ---------------------------------------------------------------- dialog ----
struct DialogState {
    std::wstring title;
    std::vector<std::wstring> lines;
    std::vector<std::wstring> buttons;
    int clicked = -1; // index into buttons, -1 = closed
};

static DialogState* g_dialog = nullptr;

 static LRESULT CALLBACK DialogProc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
    switch (msg) {
        case WM_CREATE: {
            DialogState* st = g_dialog;
            int y = 16;
            for (const std::wstring& line : st->lines) {
                CreateWindowExW(0, L"STATIC", line.c_str(),
                                WS_CHILD | WS_VISIBLE | SS_LEFT,
                                16, y, 560, 20, hwnd, nullptr, GetModuleHandleW(nullptr), nullptr);
                y += 22;
            }
            int bw = 170;
            int x = 600 - (static_cast<int>(st->buttons.size()) * (bw + 8)) / 2;
            for (size_t i = 0; i < st->buttons.size(); ++i) {
                CreateWindowExW(0, L"BUTTON", st->buttons[i].c_str(),
                                WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                x, y + 8, bw, 28, hwnd,
                                reinterpret_cast<HMENU>(static_cast<INT_PTR>(100 + i)),
                                GetModuleHandleW(nullptr), nullptr);
                x += bw + 8;
            }
            return 0;
        }
        case WM_COMMAND:
            if (HIWORD(wparam) == BN_CLICKED) {
                g_dialog->clicked = static_cast<int>(LOWORD(wparam)) - 100;
                DestroyWindow(hwnd);
                return 0;
            }
            break;
        case WM_CLOSE:
            g_dialog->clicked = -1;
            DestroyWindow(hwnd);
            return 0;
    }
    return DefWindowProcW(hwnd, msg, wparam, lparam);
}

static void show_dialog(DialogState& st) {
    static bool registered = false;
    if (!registered) {
        WNDCLASSEXW wc{sizeof(wc)};
        wc.style = CS_HREDRAW | CS_VREDRAW;
        wc.lpfnWndProc = DialogProc;
        wc.hInstance = GetModuleHandleW(nullptr);
        wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
        wc.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
        wc.lpszClassName = L"psshd.dialog";
        RegisterClassExW(&wc);
        registered = true;
    }
    g_dialog = &st;
    HWND hwnd = CreateWindowExW(WS_EX_DLGMODALFRAME, L"psshd.dialog", st.title.c_str(),
                                WS_POPUP | WS_VISIBLE | WS_SYSMENU,
                                CW_USEDEFAULT, CW_USEDEFAULT, 600, 60 + st.lines.size() * 22 + 50,
                                nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
    if (!hwnd) {
        g_dialog = nullptr;
        return;
    }
    for (HWND c = GetWindow(hwnd, GW_CHILD); c; c = GetWindow(c, GW_HWNDNEXT)) ShowWindow(c, SW_SHOWNORMAL);
    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    g_dialog = nullptr;
}

// Open a folder, optionally highlighting one file inside it. ShellExecute
// can fail silently in odd session contexts, so fall back to launching
// explorer.exe directly and report failure on stdout instead of swallowing it.
static void open_folder(const std::string& dir, const std::string& select_file = "") {
    std::wstring params;
    if (!select_file.empty()) params = L"/select,\"" + utf8_to_wide(select_file) + L"\"";
    std::wstring target = select_file.empty() ? utf8_to_wide(dir) : L"explorer.exe";
    HINSTANCE r = ShellExecuteW(nullptr, L"open", target.c_str(),
                                params.empty() ? nullptr : params.c_str(), nullptr, SW_SHOWNORMAL);
    if (reinterpret_cast<INT_PTR>(r) <= 32) {
        std::wstring cmd = L"explorer.exe";
        if (!select_file.empty()) cmd += L" /select,\"" + utf8_to_wide(select_file) + L"\"";
        else cmd += L" \"" + utf8_to_wide(dir) + L"\"";
        STARTUPINFOW si{sizeof(si)};
        PROCESS_INFORMATION pi{};
        std::vector<wchar_t> buf(cmd.begin(), cmd.end());
        buf.push_back(0);
        if (CreateProcessW(nullptr, buf.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            std::printf("ps-sshd: could not open folder %s\n", dir.c_str());
        }
    }
}

static void copy_to_clipboard(const std::string& text) {
    if (!OpenClipboard(nullptr)) return;
    EmptyClipboard();
    std::wstring w = utf8_to_wide(text);
    HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, (w.size() + 1) * sizeof(wchar_t));
    if (mem) {
        wchar_t* dst = static_cast<wchar_t*>(GlobalLock(mem));
        if (dst) {
            memcpy(dst, w.c_str(), (w.size() + 1) * sizeof(wchar_t));
            GlobalUnlock(mem);
            SetClipboardData(CF_UNICODETEXT, mem);
        } else {
            GlobalFree(mem);
        }
    }
    CloseClipboard();
}

// ------------------------------------------------------------ key material ---
static std::string pick_key_name(const std::string& ssh_dir, const std::string& base, bool replace) {
    auto exists = [&](const std::string& n) {
        return file_exists(join_path(ssh_dir, n)) || file_exists(join_path(ssh_dir, n + ".pub"));
    };
    if (replace) {
        DeleteFileW(utf8_to_wide(join_path(ssh_dir, base)).c_str());
        DeleteFileW(utf8_to_wide(join_path(ssh_dir, base + ".pub")).c_str());
        return base;
    }
    for (int suffix = 0; suffix < 1000; ++suffix) {
        std::string name = suffix == 0 ? base : base + "_" + std::to_string(suffix + 1);
        if (!exists(name)) return name;
    }
    return base; // unreachable in practice
}

static bool append_public_key(const std::string& authz_path, const std::string& pub_line) {
    std::string existing;
    read_file(authz_path, existing);
    std::string pub_blob;
    {
        // third field or second field: locate the base64 token
        size_t sp1 = pub_line.find(' ');
        if (sp1 == std::string::npos) return false;
        size_t sp2 = pub_line.find(' ', sp1 + 1);
        pub_blob = pub_line.substr(sp1 + 1, sp2 == std::string::npos ? std::string::npos : sp2 - sp1 - 1);
    }
    for (const AuthorizedKey& k : parse_authorized_keys(existing)) {
        if (k.blob_b64 == pub_blob) return true; // already authorized
    }
    std::string out = existing;
    if (!out.empty() && out.back() != '\n') out += "\n";
    out += pub_line + "\n";
    return write_file(authz_path, out);
}

// mtime of a file as a comparable 64-bit value; 0 when it cannot be read
static unsigned long long file_modified(const std::string& path) {
    WIN32_FILE_ATTRIBUTE_DATA d{};
    if (!GetFileAttributesExW(utf8_to_wide(path).c_str(), GetFileExInfoStandard, &d)) return 0;
    ULARGE_INTEGER u{};
    u.LowPart = d.ftLastWriteTime.dwLowDateTime;
    u.HighPart = d.ftLastWriteTime.dwHighDateTime;
    return u.QuadPart;
}

// every existing <base> / <base>_<N> private-key candidate under ssh_dir,
// newest first. Used to find a keypair an earlier install generated.
static std::vector<std::string> key_candidates(const std::string& ssh_dir, const std::string& base) {
    std::vector<std::string> out;
    std::wstring pattern = utf8_to_wide(join_path(ssh_dir, base + "*"));
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return out;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        std::string name = wide_to_utf8(fd.cFileName);
        bool ok = name == base;
        if (!ok && name.size() > base.size() + 1 &&
            name.compare(0, base.size() + 1, base + "_") == 0) {
            ok = true;
            for (size_t i = base.size() + 1; i < name.size(); ++i)
                if (name[i] < '0' || name[i] > '9') { ok = false; break; }
        }
        if (ok) out.push_back(name);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
    std::sort(out.begin(), out.end(), [&](const std::string& a, const std::string& b) {
        return file_modified(join_path(ssh_dir, a)) > file_modified(join_path(ssh_dir, b));
    });
    return out;
}

// ---------------------------------------------------------------- install ---
int cmd_install(const Config& cfg, int argc, char** argv) {
    if (!is_admin()) {
        wchar_t exe[MAX_PATH] = {0};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        std::wstring args;
        for (int i = 1; i < argc; ++i) {
            args += L" \"";
            args += utf8_to_wide(argv[i]);
            args += L"\"";
        }
        HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, args.c_str(), nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) <= 32) {
            std::fprintf(stderr, "ps-sshd install needs elevation; UAC was declined or failed (code %ld).\n",
                         static_cast<long>(reinterpret_cast<INT_PTR>(r)));
            return 1;
        }
        std::printf("Relaunching elevated; this window can close.\n");
        return 0;
    }
    Config resolved = cfg;
    if (!resolve_config(resolved)) {
        std::fprintf(stderr, "ps-sshd install: %s\n", resolved.error.c_str());
        return 1;
    }

    // 1. self-copy to the durable program directory. The exe the SYSTEM task
    // runs must live somewhere a standard user cannot write: a user-writable
    // target is local privilege escalation. There is deliberately NO fallback
    // path (an earlier version fell back to %LOCALAPPDATA%, which put the
    // SYSTEM exe where any process of the user could replace it); if the copy
    // to Program Files fails, the install fails. --program-dir exists for
    // isolated test installs (e2e) and must never be a production path.
    std::string program_dir = resolved.program_dir_override.empty()
        ? join_path(std::getenv("ProgramFiles") ? std::getenv("ProgramFiles") : "C:\\Program Files", "ps-sshd")
        : resolved.program_dir_override;
    std::string target_exe = join_path(program_dir, "ps-sshd.exe");
    wchar_t self[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, self, MAX_PATH);
    std::string self_path = wide_to_utf8(self);
    auto same_file = [](const std::string& a, const std::string& b) {
        wchar_t fa[MAX_PATH], fb[MAX_PATH];
        if (!GetFullPathNameW(utf8_to_wide(a).c_str(), MAX_PATH, fa, nullptr)) return false;
        if (!GetFullPathNameW(utf8_to_wide(b).c_str(), MAX_PATH, fb, nullptr)) return false;
        return _wcsicmp(fa, fb) == 0;
    };
    if (!same_file(self_path, target_exe)) {
        if (!ensure_dir(program_dir) || !copy_file_atomic(self_path, target_exe)) {
            std::fprintf(stderr,
                         "ps-sshd install: could not copy %s to %s (WinError %lu). Refusing to "
                         "register the service from a user-writable path.\n",
                         self_path.c_str(), target_exe.c_str(), GetLastError());
            return 1;
        }
    }
    // else: already running from the target path - nothing to copy (and a
    // running image cannot overwrite itself anyway).

    // firewall rule so remote clients are not stopped by an interactive prompt
    if (!set_firewall_rule(true, target_exe, resolved.task_name)) {
        std::fprintf(stderr,
                     "ps-sshd install: warning: could not create the firewall rule; "
                     "remote connections may be blocked by Windows Firewall\n");
    }

    // 2. host key
    std::string host_key = join_path(resolved.state_dir, "host_ed25519.pem");
    KeyPairPem host;
    std::string err;
    if (file_exists(host_key)) {
        std::string pem;
        if (!read_file(host_key, pem) || !load_ed25519_pem(pem, host, err)) {
            std::fprintf(stderr, "ps-sshd install: host key at %s is unreadable (%s). Refusing to silently rotate it; remove the file to generate a new one.\n", host_key.c_str(), err.c_str());
            return 1;
        }
    } else {
        if (!generate_ed25519("ps-sshd host key", host, err)) {
            std::fprintf(stderr, "ps-sshd install: keygen failed: %s\n", err.c_str());
            return 1;
        }
        if (!write_file(host_key, host.private_pem)) {
            std::fprintf(stderr, "ps-sshd install: cannot write %s\n", host_key.c_str());
            return 1;
        }
    }
    harden_acl(host_key);

    // 3. client auth key: <hostname>-<yyyymmdd>-secret under the user's .ssh.
    //    Public half goes to the user's authorized_keys AND to the service's
    //    authorized set; the private half is what control-mcp needs.
    //    --ssh-dir redirects this whole area for isolated test installs.
    std::string ssh_dir = resolved.ssh_dir_override.empty() ? user_ssh_dir() : resolved.ssh_dir_override;
    if (!resolved.ssh_dir_override.empty()) ensure_dir(ssh_dir);
    char hostbuf[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD hostlen = sizeof(hostbuf);
    GetComputerNameA(hostbuf, &hostlen);
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char datestamp[16];
    std::snprintf(datestamp, sizeof(datestamp), "%04d%02d%02d", st.wYear, st.wMonth, st.wDay);
    std::string base_name = std::string(hostbuf) + "-" + datestamp + "-secret";

    // Reinstall must not silently rotate the client key: read the CURRENT
    // state authorized set first, then look for an existing <base>/<base>_<N>
    // pair under ~/.ssh whose public blob is already in it. Reusing that pair
    // keeps control-mcp's configured key valid and adds no files. Only when
    // nothing is reusable (or --replace-key forces it) do we generate.
    std::vector<std::string> trusted_blobs;
    std::string old_authz;
    if (read_file(join_path(resolved.state_dir, "authorized_keys"), old_authz)) {
        for (const AuthorizedKey& k : parse_authorized_keys(old_authz))
            trusted_blobs.push_back(k.blob_b64);
    }
    std::string key_name;
    bool reused = false;
    if (!resolved.replace_key) {
        for (const std::string& cand : key_candidates(ssh_dir, base_name)) {
            std::string cand_priv = join_path(ssh_dir, cand);
            std::string cand_pub = cand_priv + ".pub";
            if (!file_exists(cand_priv) || !file_exists(cand_pub)) continue;
            std::string pub_text;
            if (!read_file(cand_pub, pub_text)) continue;
            std::vector<AuthorizedKey> cand_keys = parse_authorized_keys(pub_text);
            if (cand_keys.empty()) continue;
            for (const std::string& blob : trusted_blobs) {
                if (blob == cand_keys[0].blob_b64) {
                    key_name = cand;
                    reused = true;
                    break;
                }
            }
            if (reused) break;
        }
    }
    if (!reused) key_name = pick_key_name(ssh_dir, base_name, resolved.replace_key);
    std::string priv_path = join_path(ssh_dir, key_name);
    std::string pub_path = priv_path + ".pub";
    if (reused) {
        std::printf("reusing existing auth key %s\n", priv_path.c_str());
    } else if (!file_exists(priv_path) || resolved.replace_key) {
        KeyPairPem client;
        if (!generate_ed25519("ps-sshd@" + std::string(hostbuf), client, err)) {
            std::fprintf(stderr, "ps-sshd install: client keygen failed: %s\n", err.c_str());
            return 1;
        }
        std::string werr;
        if (!write_openssh_private_key(priv_path, client, werr) ||
            !write_file(pub_path, client.public_openssh_line + "\n")) {
            std::fprintf(stderr, "ps-sshd install: cannot write key pair into %s: %s\n",
                         ssh_dir.c_str(), werr.c_str());
            return 1;
        }
    }
    std::string pub_line;
    if (!read_file(pub_path, pub_line)) {
        std::fprintf(stderr, "ps-sshd install: public key missing at %s\n", pub_path.c_str());
        return 1;
    }
    pub_line.pop_back(); // strip newline if present
    if (!pub_line.empty() && pub_line.back() == '\r') pub_line.pop_back();

    // 4a. user's own authorized_keys (standard OpenSSH location)
    std::string user_authz = join_path(ssh_dir, "authorized_keys");
    if (!append_public_key(user_authz, pub_line)) {
        std::fprintf(stderr, "ps-sshd install: cannot update %s\n", user_authz.c_str());
        return 1;
    }
    // 4b. the service's authorized set - this is the gate ps-sshd checks
    std::string authz = join_path(resolved.state_dir, "authorized_keys");
    if (!append_public_key(authz, pub_line)) {
        std::fprintf(stderr, "ps-sshd install: cannot update %s\n", authz.c_str());
        return 1;
    }
    harden_acl(authz);
    harden_acl(resolved.state_dir);

    // 5. scheduled task: SYSTEM, highest, at boot, started now.
    //    Settings are written EXPLICITLY via a task XML file, because
    //    `schtasks /Create` without them silently inherits schtasks'
    //    defaults - measured on two machines: ExecutionTimeLimit PT72H
    //    (the server is killed after 72 h of continuous run), no
    //    restart-on-failure, and battery start/stop refusals (a laptop
    //    simply stops running ps-sshd when unplugged). The XML shape
    //    below was verified by create+export round-trip on a live box:
    //    every setting comes back unchanged, including RestartOnFailure
    //    (which the Set-ScheduledTask CIM path drops). /Create /XML
    //    carries the principal, so no /RU or /RL is passed. The exe path
    //    and state dir are passed as XML text instead of the old quoted
    //    /TR command string.
    std::string task_args = "serve --port " + std::to_string(resolved.port) +
                            " --state-dir \"" + resolved.state_dir + "\"";
    std::string task_xml =
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n"
        "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n"
        "  <Triggers>\n"
        "    <BootTrigger>\n"
        "      <Enabled>true</Enabled>\n"
        "    </BootTrigger>\n"
        "  </Triggers>\n"
        "  <Principals>\n"
        "    <Principal id=\"Author\">\n"
        "      <UserId>S-1-5-18</UserId>\n"
        "      <RunLevel>HighestAvailable</RunLevel>\n"
        "    </Principal>\n"
        "  </Principals>\n"
        "  <Settings>\n"
        "    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\n"  // no time limit; absent element = PT72H
        "    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n"
        "    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n"
        "    <StartWhenAvailable>true</StartWhenAvailable>\n"
        "    <RestartOnFailure>\n"
        "      <Interval>PT1M</Interval>\n"
        "      <Count>999</Count>\n"
        "    </RestartOnFailure>\n"
        "  </Settings>\n"
        "  <Actions Context=\"Author\">\n"
        "    <Exec>\n"
        "      <Command>" + xml_escape(target_exe) + "</Command>\n"
        "      <Arguments>" + xml_escape(task_args) + "</Arguments>\n"
        "    </Exec>\n"
        "  </Actions>\n"
        "</Task>\n";
    // schtasks' /XML reader matches its own export format: UTF-16LE with BOM.
    // Path bytes are converted with CP_ACP, matching the ANSI handling the
    // rest of this installer uses for schtasks arguments.
    int wlen = MultiByteToWideChar(CP_ACP, 0, task_xml.c_str(), -1, nullptr, 0);
    std::wstring wide_xml(static_cast<size_t>(wlen > 0 ? wlen - 1 : 0), L'\0');
    if (wlen > 0) MultiByteToWideChar(CP_ACP, 0, task_xml.c_str(), -1, wide_xml.data(), wlen);
    const char* temp_dir = std::getenv("TEMP");
    std::string xml_path = std::string(temp_dir ? temp_dir : ".") + "\\ps-sshd-install.xml";
    FILE* f = std::fopen(xml_path.c_str(), "wb");
    if (f == nullptr) {
        std::fprintf(stderr, "ps-sshd install: cannot write task XML to %s\n", xml_path.c_str());
        return 1;
    }
    const unsigned char bom[2] = {0xFF, 0xFE};
    std::fwrite(bom, 1, 2, f);
    if (wlen > 0) std::fwrite(wide_xml.data(), sizeof(wide_xml[0]), wide_xml.size(), f);
    std::fclose(f);
    std::string create = "schtasks /Create /F /TN \"" + resolved.task_name + "\" /XML \"" + xml_path + "\"";
    std::string create_out = run_capture(create);
    std::remove(xml_path.c_str());
    if (create_out.find("SUCCESS") == std::string::npos) {
        std::fprintf(stderr, "ps-sshd install: schtasks create failed:\n%s\n", create_out.c_str());
        return 1;
    }
    std::string run_out = run_capture("schtasks /Run /TN \"" + resolved.task_name + "\"");
    bool started_now = run_out.find("SUCCESS") != std::string::npos;

    // 6. verify it is actually listening
    bool listening = false;
    for (int i = 0; i < 40 && !listening; ++i) {
        listening = port_open(static_cast<uint16_t>(resolved.port));
        if (!listening) Sleep(200);
    }

    std::string fingerprint = "SHA256:" + ssh_fingerprint(host.wire_blob);
    std::printf("ps-sshd installed:\n  exe        : %s\n  state      : %s\n  port       : %d (listening: %s)\n  host key   : %s\n  auth key   : %s\n  task       : %s (SYSTEM, ONSTART, started now: %s)\n",
                target_exe.c_str(), resolved.state_dir.c_str(), resolved.port,
                listening ? "yes" : "NOT YET", fingerprint.c_str(), priv_path.c_str(),
                resolved.task_name.c_str(), started_now ? "yes" : "no (start it from taskschd.msc)");

    // 7. closing dialog with the auth key and open actions
    const wchar_t* ci = _wgetenv(L"PS_SSHD_CI");
    if (ci && ci[0] == L'1') {
        // automation: dialogs would block forever without a human to close them
        std::printf("ps-sshd install: CI mode, dialog suppressed.\n");
        std::printf("  auth private key : %s\n", priv_path.c_str());
        std::printf("  authorized in    : %s\n", authz.c_str());
        return 0;
    }
    DialogState dlg;
    dlg.title = L"ps-sshd installed";
    dlg.lines = {
        L"Service: " + utf8_to_wide(target_exe),
        L"Listening on 0.0.0.0:" + std::to_wstring(resolved.port) + (listening ? L" (verified)" : L" (NOT verified yet)"),
        L"Host fingerprint: " + utf8_to_wide(fingerprint),
        L"",
        L"Authentication key (private) - control-mcp needs this file",
        L"to authenticate against this system; keep it secret:",
        L"  " + utf8_to_wide(priv_path),
        L"Public half added to:",
        L"  " + utf8_to_wide(user_authz),
        L"  " + utf8_to_wide(authz),
        L"",
        L"Point control-mcp at this host using that private key.",
    };
    dlg.buttons = {L"Open private key", L"Open .ssh folder", L"Copy public key", L"Close"};
    show_dialog(dlg);
    switch (dlg.clicked) {
        case 0: open_folder(ssh_dir, priv_path); break;   // show the key file in place
        case 1: open_folder(ssh_dir); break;              // plain folder open
        case 2: copy_to_clipboard(pub_line); break;
        default: break;
    }
    return 0;
}

// -------------------------------------------------------------- uninstall ---
int cmd_uninstall(const Config& cfg, int argc, char** argv) {
    if (!is_admin()) {
        wchar_t exe[MAX_PATH] = {0};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        // Forward every argument (argv[1] is the "uninstall" mode token) so
        // the elevated child uninstalls the same task/state/program targets.
        std::wstring args;
        for (int i = 1; i < argc; ++i) {
            args += L" \"";
            args += utf8_to_wide(argv[i]);
            args += L"\"";
        }
        HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, args.c_str(), nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) <= 32) {
            std::fprintf(stderr, "ps-sshd uninstall needs elevation; UAC declined (code %ld).\n",
                         static_cast<long>(reinterpret_cast<INT_PTR>(r)));
            return 1;
        }
        return 0;
    }
    set_firewall_rule(false, "", cfg.task_name);
    std::string task = cfg.task_name;
    run_capture("schtasks /End /TN \"" + task + "\"");
    std::string del = run_capture("schtasks /Delete /F /TN \"" + task + "\"");
    bool gone = del.find("SUCCESS") != std::string::npos ||
                del.find("cannot find") != std::string::npos ||
                del.find("not found") != std::string::npos;
    std::printf("task removal: %s", del.c_str());
    if (!cfg.purge) return gone ? 0 : 1;

    // purge: remove state and the installed program directory, permanently
    // (no Recycle Bin - these contain key material; F16 dropped FOF_ALLOWUNDO)
    bool ok = true;
    std::string state_dir = cfg.state_dir.empty() ? join_path(program_data_dir(), "ps-sshd") : cfg.state_dir;
    std::string program_dir = cfg.program_dir_override.empty()
        ? join_path(std::getenv("ProgramFiles") ? std::getenv("ProgramFiles") : "C:\\Program Files", "ps-sshd")
        : cfg.program_dir_override;
    for (const std::string& dir : {state_dir, program_dir}) {
        SHFILEOPSTRUCTW fo{};
        std::wstring from = utf8_to_wide(dir) + std::wstring(1, L'\0');
        fo.pFrom = from.c_str();
        fo.pTo = nullptr;
        fo.wFunc = FO_DELETE;
        fo.fFlags = FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT;
        if (SHFileOperationW(&fo) != 0) ok = false;
    }
    if (!ok) {
        std::fprintf(stderr, "ps-sshd uninstall: purge removed something it could not; see above\n");
        return 1;
    }
    return 0;
}

// ---------------------------------------------------------------- upgrade ---
// Binary-only service update: stop the task, wait for the image handle to be
// released, swap the exe in the program dir, restart, verify. Never touches
// keys, authorized_keys, firewall, or the task definition - the trust state
// must survive an upgrade byte-identical. (install mints client keys; upgrade
// must not.)
static uint32_t listener_owner_pid(uint16_t port);
static std::string process_image_path(uint32_t pid);
static std::string xml_command(const std::string& xml);

// True when `path` can be opened for exclusive write - i.e. no running image
// still holds it - which is what copy_file_atomic's replace step needs. A
// missing file counts as unlocked (the copy would create it).
static bool file_unlocked(const std::string& path) {
    if (!file_exists(path)) return true;
    HANDLE h = CreateFileW(utf8_to_wide(path).c_str(), GENERIC_WRITE, 0, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

static bool same_path_ci(const std::string& a, const std::string& b) {
    return _wcsicmp(utf8_to_wide(a).c_str(), utf8_to_wide(b).c_str()) == 0;
}

// Waits up to timeout_ms for the listener on `port` to disappear, the old
// process to exit, and the target image to unlock. The poll rhythm comes from
// poll_backoff_ms (unit-tested); the waits themselves are not.
static bool wait_service_stopped(uint16_t port, uint32_t old_pid,
                                 const std::string& target_exe, uint64_t timeout_ms) {
    auto stopped = [&]() {
        return listener_owner_pid(port) == 0 &&
               (old_pid == 0 || process_image_path(old_pid).empty()) &&
               file_unlocked(target_exe);
    };
    ULONGLONG start = GetTickCount64();
    int attempt = 0;
    while (GetTickCount64() - start < timeout_ms) {
        if (stopped()) return true;
        Sleep(poll_backoff_ms(++attempt, 100, 500));
    }
    return stopped();
}

static bool wait_listening(uint16_t port, uint64_t timeout_ms) {
    ULONGLONG start = GetTickCount64();
    int attempt = 0;
    while (GetTickCount64() - start < timeout_ms) {
        if (port_open(port)) return true;
        Sleep(poll_backoff_ms(++attempt, 100, 500));
    }
    return port_open(port);
}

int cmd_upgrade(const Config& cfg, int argc, char** argv) {
    if (!is_admin()) {
        wchar_t exe[MAX_PATH] = {0};
        GetModuleFileNameW(nullptr, exe, MAX_PATH);
        // Forward every argument so the elevated child upgrades the same
        // task/program targets.
        std::wstring args;
        for (int i = 1; i < argc; ++i) {
            args += L" \"";
            args += utf8_to_wide(argv[i]);
            args += L"\"";
        }
        HINSTANCE r = ShellExecuteW(nullptr, L"runas", exe, args.c_str(), nullptr, SW_SHOWNORMAL);
        if (reinterpret_cast<INT_PTR>(r) <= 32) {
            std::fprintf(stderr, "ps-sshd upgrade needs elevation; UAC declined (code %ld).\n",
                         static_cast<long>(reinterpret_cast<INT_PTR>(r)));
            return 1;
        }
        return 0;
    }

    Config resolved = cfg;
    if (!resolve_config(resolved)) {
        std::fprintf(stderr, "ps-sshd upgrade: %s\n", resolved.error.c_str());
        return 1;
    }
    const std::string task = resolved.task_name;
    const std::string program_dir = resolved.program_dir_override.empty()
        ? join_path(std::getenv("ProgramFiles") ? std::getenv("ProgramFiles") : "C:\\Program Files",
                    "ps-sshd")
        : resolved.program_dir_override;
    const std::string target_exe = join_path(program_dir, "ps-sshd.exe");
    const std::string authz_path = join_path(resolved.state_dir, "authorized_keys");
    const uint16_t port = static_cast<uint16_t>(resolved.port);

    wchar_t self_w[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, self_w, MAX_PATH);
    const std::string self_exe = wide_to_utf8(self_w);

    // Upgrade never installs: the task must already exist, and (when the XML
    // says) it must point at the very binary we are about to swap.
    const std::string query = run_capture("schtasks /Query /TN \"" + task + "\" /XML");
    const bool has_task = query.find("<URI>") != std::string::npos &&
                          query.find(task) != std::string::npos;
    const std::string refusal =
        task_gate_refusal(has_task, "upgrade", "run 'ps-sshd install' first");
    if (!refusal.empty()) {
        std::fprintf(stderr, "%s\n", refusal.c_str());
        return 1;
    }
    const std::string task_exe = xml_command(query);
    if (!task_exe.empty() && !same_path_ci(task_exe, target_exe)) {
        std::fprintf(stderr, "ps-sshd upgrade: task '%s' runs '%s', not '%s'; refusing to "
                             "swap a binary the task does not run\n",
                     task.c_str(), task_exe.c_str(), target_exe.c_str());
        return 1;
    }

    // Before-state: listener PID, deployed hash, trust hash.
    const uint32_t old_pid = listener_owner_pid(port);
    const std::string old_hash = sha256_file_hex(target_exe);
    const std::string authz_before = sha256_file_hex(authz_path);
    std::printf("upgrade: task '%s' -> %s\n", task.c_str(), target_exe.c_str());
    std::printf("  before: listener pid %u, deployed sha256 %s\n", old_pid,
                old_hash.empty() ? "(missing)" : old_hash.c_str());

    // Stop, then wait for the image handle to release (bounded retry). If it
    // never does, put the old service back and abort without touching bytes.
    run_capture("schtasks /End /TN \"" + task + "\"");
    if (!wait_service_stopped(port, old_pid, target_exe, 10000)) {
        std::fprintf(stderr, "ps-sshd upgrade: image not released after /End (listener up or "
                             "file locked); restoring old service\n");
        run_capture("schtasks /Run /TN \"" + task + "\"");
        return 1;
    }

    // Swap the binary. Running from the target path itself? Nothing to copy.
    bool swap_ok = true;
    if (same_path_ci(self_exe, target_exe)) {
        std::printf("  running exe is already the target; copy skipped\n");
    } else if (!copy_file_atomic(self_exe, target_exe)) {
        swap_ok = false;
        std::fprintf(stderr, "ps-sshd upgrade: could not copy %s -> %s\n",
                     self_exe.c_str(), target_exe.c_str());
    }
    const std::string source_hash = sha256_file_hex(self_exe);
    const std::string deployed_hash = sha256_file_hex(target_exe);
    const bool hash_ok = swap_ok && !source_hash.empty() && source_hash == deployed_hash;
    if (swap_ok && !hash_ok) {
        std::fprintf(stderr, "ps-sshd upgrade: deployed sha256 %s != source sha256 %s\n",
                     deployed_hash.c_str(), source_hash.c_str());
    }

    // Restart no matter what happened above - the service must never be left
    // down silently - then verify the listener came back.
    run_capture("schtasks /Run /TN \"" + task + "\"");
    bool listening = wait_listening(port, 20000);
    if (!listening) {
        run_capture("schtasks /Run /TN \"" + task + "\""); // one last chance
        listening = wait_listening(port, 5000);
    }
    const uint32_t new_pid = listener_owner_pid(port);
    const std::string authz_after = sha256_file_hex(authz_path);
    const bool authz_same = !authz_before.empty() && authz_before == authz_after;

    std::printf("  after : listener pid %u, deployed sha256 %s\n", new_pid,
                deployed_hash.empty() ? "(missing)" : deployed_hash.c_str());
    std::printf("  source sha256 %s; deployed==source: %s\n",
                source_hash.empty() ? "(missing)" : source_hash.c_str(),
                hash_ok ? "yes" : "no");
    std::printf("  authz sha256 before %s / after %s -> %s\n",
                authz_before.empty() ? "(missing)" : authz_before.c_str(),
                authz_after.empty() ? "(missing)" : authz_after.c_str(),
                authz_same ? "unchanged" : "CHANGED");

    if (!listening) {
        std::fprintf(stderr, "ps-sshd upgrade: FAILED - service is not listening on port %u "
                             "after restart attempts. Manual recovery: schtasks /Run /TN \"%s\"\n",
                     port, task.c_str());
        return 1;
    }
    if (!hash_ok || !authz_same) {
        std::fprintf(stderr, "ps-sshd upgrade: service is running but post-conditions failed "
                             "(deployed==source: %s, authz unchanged: %s); investigate before "
                             "trusting it\n",
                     hash_ok ? "yes" : "no", authz_same ? "yes" : "no");
        return 1;
    }
    std::printf("ps-sshd upgrade: OK - pid %u -> %u, binary swapped, trust state untouched\n",
                old_pid, new_pid);
    return 0;
}

// ----------------------------------------------------------------- keygen ---
int cmd_keygen(const Config& cfg) {
    if (cfg.host_key) {
        Config resolved = cfg;
        if (!resolve_config(resolved)) {
            std::fprintf(stderr, "ps-sshd keygen --host: %s\n", resolved.error.c_str());
            return 1;
        }
        std::string path = join_path(resolved.state_dir, "host_ed25519.pem");
        if (file_exists(path)) {
            std::fprintf(stderr, "ps-sshd keygen --host: %s already exists\n", path.c_str());
            return 1;
        }
        KeyPairPem host;
        std::string err;
        if (!generate_ed25519("ps-sshd host key", host, err) || !write_file(path, host.private_pem)) {
            std::fprintf(stderr, "ps-sshd keygen --host failed: %s\n", err.c_str());
            return 1;
        }
        harden_acl(path);
        std::printf("host key   : %s\n", path.c_str());
        std::printf("fingerprint: SHA256:%s\n", ssh_fingerprint(host.wire_blob).c_str());
        std::printf("%s\n", host.public_openssh_line.c_str());
        return 0;
    }
    std::string ssh_dir = cfg.ssh_dir_override.empty() ? user_ssh_dir() : cfg.ssh_dir_override;
    if (!cfg.ssh_dir_override.empty()) ensure_dir(ssh_dir);
    std::string name = pick_key_name(ssh_dir, cfg.key_name, cfg.replace_key);
    KeyPairPem pair;
    std::string err;
    if (!generate_ed25519("ps-sshd client " + name, pair, err)) {
        std::fprintf(stderr, "ps-sshd keygen failed: %s\n", err.c_str());
        return 1;
    }
    std::string priv = join_path(ssh_dir, name);
    std::string pub = priv + ".pub";
    std::string werr;
    if (!write_openssh_private_key(priv, pair, werr) ||
        !write_file(pub, pair.public_openssh_line + "\n")) {
        std::fprintf(stderr, "ps-sshd keygen: cannot write into %s: %s\n", ssh_dir.c_str(), werr.c_str());
        return 1;
    }
    std::printf("private: %s\npublic : %s\n%s\n", priv.c_str(), pub.c_str(), pair.public_openssh_line.c_str());
    std::printf("append the public line to the target's ps-sshd authorized_keys (state dir \\authorized_keys).\n");
    return 0;
}

// ----------------------------------------------------------------- status ---
// Owner PID of the TCP listener on `port`, via GetExtendedTcpTable - no text
// parsing traps (netstat column layout varies with locale and Windows version).
static uint32_t listener_owner_pid(uint16_t port) {
    DWORD size = 0;
    // First call with a null buffer reports the required size (it is expected
    // to fail with ERROR_INSUFFICIENT_BUFFER); only a zero size is fatal.
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_LISTENER, 0);
    if (size == 0) return 0;
    std::vector<unsigned char> buf(size);
    auto* table = reinterpret_cast<MIB_TCPTABLE_OWNER_PID*>(buf.data());
    if (GetExtendedTcpTable(table, &size, FALSE, AF_INET,
                            TCP_TABLE_OWNER_PID_LISTENER, 0) != NO_ERROR)
        return 0;
    for (DWORD i = 0; i < table->dwNumEntries; ++i) {
        const MIB_TCPROW_OWNER_PID& row = table->table[i];
        if (row.dwState != MIB_TCP_STATE_LISTEN) continue;
        uint16_t local =
            static_cast<uint16_t>(ntohs(static_cast<unsigned short>(row.dwLocalPort)));
        if (local == port) return row.dwOwningPid;
    }
    return 0;
}

static std::string process_image_path(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return std::string();
    wchar_t buf[2048] = {};
    DWORD len = static_cast<DWORD>(sizeof(buf) / sizeof(buf[0]));
    std::string out;
    if (QueryFullProcessImageNameW(h, 0, buf, &len)) out = wide_to_utf8(buf);
    CloseHandle(h);
    return out;
}

// <Command>...</Command> from the scheduled task's XML export (the action exe).
static std::string xml_command(const std::string& xml) {
    size_t s = xml.find("<Command>");
    if (s == std::string::npos) return std::string();
    s += std::string("<Command>").size();
    size_t e = xml.find("</Command>", s);
    if (e == std::string::npos) return std::string();
    std::string cmd = xml.substr(s, e - s);
    if (cmd.size() >= 2 && cmd.front() == '"' && cmd.back() == '"')
        cmd = cmd.substr(1, cmd.size() - 2);
    return cmd;
}

int cmd_status(const Config& cfg) {
    Config resolved = cfg;
    resolve_config(resolved);
    std::string query = run_capture("schtasks /Query /TN \"" + cfg.task_name + "\" /XML");
    bool has_task = query.find("<URI>") != std::string::npos &&
                    query.find(cfg.task_name) != std::string::npos;
    std::string task_cmd = has_task ? xml_command(query) : std::string();
    uint16_t port = static_cast<uint16_t>(resolved.port);
    bool listening = port_open(port);
    uint32_t owner = listening ? listener_owner_pid(port) : 0;
    std::printf("task registered : %s\n", has_task ? "yes" : "no");
    if (!task_cmd.empty()) std::printf("task exe        : %s\n", task_cmd.c_str());
    std::printf("port %d listening: %s\n", port, listening ? "yes" : "no");
    if (!listening) {
        std::printf("listen owner    : (none)\n");
    } else if (owner == 0) {
        std::printf("listen owner    : (pid unknown)\n");
    } else {
        std::string img = process_image_path(owner);
        std::printf("listen owner    : PID %u (%s)\n", owner,
                    img.empty() ? "image unknown" : img.c_str());
        if (!img.empty() && !task_cmd.empty() &&
            _wcsicmp(utf8_to_wide(img).c_str(), utf8_to_wide(task_cmd).c_str()) != 0) {
            std::printf("ZOMBIE: listener owner does not match the registered task action\n");
        }
    }
    std::printf("state dir       : %s\n", resolved.state_dir.c_str());
    std::string authz;
    if (read_file(join_path(resolved.state_dir, "authorized_keys"), authz)) {
        std::printf("authorized keys : %zu\n", parse_authorized_keys(authz).size());
    } else {
        std::printf("authorized keys : (no file)\n");
    }
    return 0;
}

// ------------------------------------------------------------ fingerprint ---
int cmd_fingerprint(const Config& cfg) {
    Config resolved = cfg;
    resolve_config(resolved);
    std::string pem;
    if (!read_file(join_path(resolved.state_dir, "host_ed25519.pem"), pem)) {
        std::fprintf(stderr, "ps-sshd fingerprint: no host key at %s\n", resolved.state_dir.c_str());
        return 1;
    }
    KeyPairPem key;
    std::string err;
    if (!load_ed25519_pem(pem, key, err)) {
        std::fprintf(stderr, "ps-sshd fingerprint: %s\n", err.c_str());
        return 1;
    }
    std::printf("SHA256:%s\n", ssh_fingerprint(key.wire_blob).c_str());
    std::printf("%s\n", key.public_openssh_line.c_str());
    return 0;
}

// -------------------------------------------------------------------- keygc ---
namespace {

// Strict match: <dir_prefix><8 digits>-secret[_<digits>]. Anything else in the
// directory (other hosts, other tools' files) is ignored.
bool matches_secret_name(const std::string& name, const std::string& dir_prefix) {
    const size_t d = dir_prefix.size();
    if (name.size() < d + 8 + 7) return false; // "-secret" is 7 chars
    if (name.compare(0, d, dir_prefix) != 0) return false;
    for (size_t i = 0; i < 8; ++i)
        if (name[d + i] < '0' || name[d + i] > '9') return false;
    if (name.compare(d + 8, 7, "-secret") != 0) return false;
    const size_t rest = d + 15;
    if (rest == name.size()) return true; // base name, no suffix
    if (name[rest] != '_') return false;
    for (size_t i = rest + 1; i < name.size(); ++i)
        if (name[i] < '0' || name[i] > '9') return false;
    return true;
}

// Numeric install suffix (_2, _3, ...); no suffix = 0 (sorts first).
long long secret_suffix(const std::string& name) {
    const size_t u = name.find('_');
    if (u == std::string::npos) return 0;
    return std::atoll(name.substr(u + 1).c_str());
}

size_t count_lines(const std::string& s) {
    size_t n = 0;
    for (char c : s)
        if (c == '\n') ++n;
    if (!s.empty() && s.back() != '\n') ++n;
    return n;
}

} // namespace

int cmd_keygc(const Config& cfg) {
    char hostbuf[256] = {};
    DWORD hostlen = sizeof(hostbuf);
    if (!GetComputerNameA(hostbuf, &hostlen)) {
        std::fprintf(stderr, "ps-sshd keygc: GetComputerName failed (%lu)\n", GetLastError());
        return 1;
    }
    const std::string dir_prefix = std::string(hostbuf, hostlen) + "-";
    const std::string ssh_dir =
        cfg.ssh_dir_override.empty() ? user_ssh_dir() : cfg.ssh_dir_override;
    const std::string state_authz = join_path(cfg.state_dir, "authorized_keys");

    // The state authorized_keys is the trust set: a pair is KEEP only while its
    // blob is in it. Without it we cannot tell stale from active — refuse.
    std::string state_text;
    if (!read_file(state_authz, state_text)) {
        std::fprintf(stderr,
                     "ps-sshd keygc: cannot read %s - refusing to classify without "
                     "the state trust set\n",
                     state_authz.c_str());
        return 1;
    }
    std::set<std::string> trusted;
    for (const AuthorizedKey& k : parse_authorized_keys(state_text))
        trusted.insert(k.blob_b64);
    if (trusted.empty()) {
        std::fprintf(stderr,
                     "ps-sshd keygc: %s contains no parsable keys - refusing to "
                     "classify (every pair would look orphaned)\n",
                     state_authz.c_str());
        return 1;
    }

    // Scan the ssh dir for <host>-<date>-secret[_N]{,.pub} candidates.
    // F8: enumerate with a NEUTRAL wildcard and filter on the LITERAL host
    // prefix below (matches_secret_name), instead of interpolating the
    // computer name into the FindFirstFile pattern — a name containing
    // wildcard-ish characters would otherwise make this host's keys
    // invisible to keygc.
    std::map<std::string, KeyPairInfo> pairs;
    // Entries that are not managed-key names are skipped by design (other
    // hosts', other tools' files) — but a silent skip makes the pair count
    // above look complete when it is not. Count them and say so.
    size_t ignored_names = 0;
    std::wstring pattern = utf8_to_wide(join_path(ssh_dir, "*"));
    WIN32_FIND_DATAW fd{};
    HANDLE h = FindFirstFileW(pattern.c_str(), &fd);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            std::string name = wide_to_utf8(fd.cFileName);
            bool is_pub = false;
            std::string base = name;
            if (name.size() > 4 && name.compare(name.size() - 4, 4, ".pub") == 0) {
                is_pub = true;
                base = name.substr(0, name.size() - 4);
            }
            if (!matches_secret_name(base, dir_prefix)) {
                ++ignored_names;
                continue;
            }
            KeyPairInfo& p = pairs[base];
            p.name = base;
            if (is_pub)
                p.have_pub = true;
            else
                p.have_priv = true;
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    for (auto& kv : pairs) {
        KeyPairInfo& p = kv.second;
        if (!p.have_pub) continue;
        std::string pub_text;
        if (!read_file(join_path(ssh_dir, p.name + ".pub"), pub_text)) continue;
        std::vector<AuthorizedKey> keys = parse_authorized_keys(pub_text);
        if (keys.size() == 1) p.pub_blob = keys[0].blob_b64;
    }

    std::vector<std::pair<std::string, KeyPairInfo>> ordered(pairs.begin(), pairs.end());
    std::sort(ordered.begin(), ordered.end(),
              [](const std::pair<std::string, KeyPairInfo>& a,
                 const std::pair<std::string, KeyPairInfo>& b) {
                  const long long sa = secret_suffix(a.first), sb = secret_suffix(b.first);
                  if (sa != sb) return sa < sb;
                  return a.first < b.first;
              });

    std::printf("keygc %s\n", cfg.apply ? "APPLY" : "dry-run (pass --apply to execute)");
    std::printf("ssh dir:  %s\n", ssh_dir.c_str());
    std::printf("state:    %s (%zu trusted blob(s))\n", state_authz.c_str(), trusted.size());
    std::printf("\npairs (%zu):\n", ordered.size());
    size_t n_keep = 0, n_del = 0, n_del_files = 0;
    for (const auto& kv : ordered) {
        const KeyPairInfo& p = kv.second;
        const PairVerdict v = classify_keypair(p, trusted);
        if (v.verdict == KeyPairVerdict::Keep) {
            ++n_keep;
        } else {
            ++n_del;
            n_del_files += (p.have_priv ? 1 : 0) + (p.have_pub ? 1 : 0);
        }
        std::printf("  %-6s %-32s%s%s  (%s)\n",
                    v.verdict == KeyPairVerdict::Keep ? "KEEP" : "DELETE", p.name.c_str(),
                    p.have_priv ? "" : " [no priv]", p.have_pub ? "" : " [no pub]",
                    v.reason.c_str());
    }
    std::printf("summary: %zu pair(s): %zu keep, %zu delete (%zu file(s))\n",
                ordered.size(), n_keep, n_del, n_del_files);
    if (ignored_names > 0) {
        std::printf(
            "note: %zu entr%s in the ssh dir are not managed-key names "
            "(%s<date>-secret[_N]) and were NOT classified or touched\n",
            ignored_names, ignored_names == 1 ? "y" : "ies", dir_prefix.c_str());
    }

    // authorized_keys prune preview (user file + state file).
    struct AuthzJob {
        std::string path;
        std::string original;
        std::string kept;
        std::vector<std::string> removed;
    };
    std::vector<AuthzJob> jobs;
    const std::string user_authz = join_path(ssh_dir, "authorized_keys");
    const std::string* paths[] = {&user_authz, &state_authz};
    for (const std::string* path : paths) {
        std::string text;
        if (!read_file(*path, text)) {
            std::printf("\nauthorized_keys: %s (unreadable - skipped)\n", path->c_str());
            continue;
        }
        PruneResult pr = prune_authorized_keys(text, trusted);
        jobs.push_back({*path, text, pr.kept_text, pr.removed});
    }
    std::printf("\nauthorized_keys prune (trusted set = state file):\n");
    for (const AuthzJob& j : jobs) {
        const size_t total = count_lines(j.original);
        std::printf("  %s: %zu line(s) -> keep %zu, remove %zu\n", j.path.c_str(), total,
                    total - j.removed.size(), j.removed.size());
        for (const std::string& rm : j.removed) {
            const std::string show =
                rm.size() > 72 ? rm.substr(0, 72) + "..." : rm;
            std::printf("    - %s\n", show.c_str());
        }
    }

    if (!cfg.apply) {
        std::printf("\ndry-run only: no files touched. Re-run with --apply.\n");
        return 0;
    }

    int rc = 0;
    size_t deleted_files = 0;
    for (const auto& kv : ordered) {
        const PairVerdict v = classify_keypair(kv.second, trusted);
        if (v.verdict != KeyPairVerdict::Delete) continue;
        const std::string files[] = {join_path(ssh_dir, kv.second.name),
                                     join_path(ssh_dir, kv.second.name + ".pub")};
        for (const std::string& f : files) {
            if (!file_exists(f)) continue;
            if (DeleteFileW(utf8_to_wide(f).c_str())) {
                ++deleted_files;
                std::printf("deleted: %s\n", f.c_str());
            } else {
                std::printf("FAILED to delete %s (err %lu)\n", f.c_str(), GetLastError());
                rc = 1;
            }
        }
    }
    size_t pruned_lines = 0;
    for (const AuthzJob& j : jobs) {
        if (j.removed.empty()) continue;
        std::string bak = j.path + ".bak";
        if (!write_file(bak, j.original)) {
            // Original dir not writable: keep the backup in %TEMP% and say so.
            char tmpdir[MAX_PATH] = {};
            GetTempPathA(MAX_PATH, tmpdir);
            const size_t slash = j.path.find_last_of("\\/");
            bak = join_path(tmpdir,
                            slash == std::string::npos ? j.path : j.path.substr(slash + 1));
            bak += ".bak";
            if (!write_file(bak, j.original)) {
                std::printf("FAILED to back up %s (no writable location) - skipping prune\n",
                            j.path.c_str());
                rc = 1;
                continue;
            }
            std::printf("backup written to %s (dir not writable)\n", bak.c_str());
        }
        if (!write_file(j.path, j.kept)) {
            std::printf("FAILED to write %s\n", j.path.c_str());
            rc = 1;
            continue;
        }
        pruned_lines += j.removed.size();
        std::printf("pruned: %s (removed %zu line(s); backup: %s)\n", j.path.c_str(),
                    j.removed.size(), bak.c_str());
    }
    std::printf("\nkeygc apply complete: %zu file(s) deleted, %zu authz line(s) pruned%s\n",
                deleted_files, pruned_lines, rc == 0 ? "" : " (with errors above)");
    return rc;
}

} // namespace psshd