// Winsock first: winsock2.h must precede windows.h, and the accepted-socket
// hardening below needs TCP_NODELAY/IPPROTO_TCP.
#ifdef _WIN32
#ifndef _WINSOCK2_H
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
#endif

#include "server.h"

#include "audit.h"
#include "authz.h"
#include "bridge.h"
#include "sftp_ops.h"
#include "sftp_path.h"
#include "util.h"

#include <libssh/libssh.h>
#include <libssh/server.h>
#include <libssh/callbacks.h>
#include <libssh/sftp.h>

#include <windows.h>
#ifdef _WIN32
#include <dbghelp.h>
#endif

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#ifdef _WIN32
#include <malloc.h> // alloca (crash dumper)
#endif
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#ifdef _WIN32
// Task 7 crash diagnostics (diagnostic builds only): env-gated symbolized
// stack dumper for access violations. Installed by cmd_serve when
// PS_SSHD_CRASHDUMP=1; requires a PDB next to the exe (/Zi build) to resolve
// names. Best effort: every call is checked, nothing here may throw.
static LONG WINAPI ps_sshd_crash_filter(EXCEPTION_POINTERS* ep) {
    if (ep == nullptr || ep->ExceptionRecord == nullptr)
        return EXCEPTION_EXECUTE_HANDLER;
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (h == INVALID_HANDLE_VALUE || h == nullptr)
        return EXCEPTION_EXECUTE_HANDLER;
    HMODULE self_base = nullptr;
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                       (LPCWSTR)&ps_sshd_crash_filter, &self_base);
    char buf[768];
    int n = _snprintf_s(buf, sizeof(buf), _TRUNCATE,
                        "\n*** ps-sshd crash: code 0x%08X address %p "
                        "faultaddr %p self %p rva 0x%llX ***\n",
                        (unsigned)ep->ExceptionRecord->ExceptionCode,
                        ep->ExceptionRecord->ExceptionAddress,
                        ep->ExceptionRecord->NumberParameters > 1
                            ? (void*)ep->ExceptionRecord->ExceptionInformation[1]
                            : (void*)0,
                        (void*)self_base,
                        (unsigned long long)((uintptr_t)ep->ExceptionRecord
                                                 ->ExceptionAddress -
                                             (uintptr_t)self_base));
    if (n > 0) {
        DWORD w = 0;
        WriteFile(h, buf, (DWORD)n, &w, nullptr);
    }
    HANDLE proc = GetCurrentProcess();
    HANDLE thr = GetCurrentThread();
    static bool syms_ready = false;
    if (!syms_ready) {
        SymSetOptions(SYMOPT_LOAD_LINES | SYMOPT_DEFERRED_LOADS |
                      SYMOPT_UNDNAME);
        SymInitialize(proc, nullptr, TRUE);
        syms_ready = true;
    }
    STACKFRAME64 sf;
    ZeroMemory(&sf, sizeof(sf));
    sf.AddrPC.Offset = ep->ContextRecord->Rip;
    sf.AddrPC.Mode = AddrModeFlat;
    sf.AddrStack.Offset = ep->ContextRecord->Rsp;
    sf.AddrStack.Mode = AddrModeFlat;
    int depth = 0;
    while (depth < 48) {
        if (!StackWalk64(IMAGE_FILE_MACHINE_AMD64, proc, thr, &sf,
                         ep->ContextRecord, nullptr,
                         &SymFunctionTableAccess64, &SymGetModuleBase64,
                         nullptr))
            break;
        char line[640];
        SYMBOL_INFO* si =
            (SYMBOL_INFO*)alloca(sizeof(SYMBOL_INFO) + 512);
        si->SizeOfStruct = sizeof(SYMBOL_INFO);
        si->MaxNameLen = 255;
        DWORD64 disp64 = 0;
        if (SymFromAddr(proc, sf.AddrPC.Offset, &disp64, si) != 0) {
            IMAGEHLP_LINE64 ln;
            ZeroMemory(&ln, sizeof(ln));
            ln.SizeOfStruct = sizeof(ln);
            DWORD lineDisp = 0;
            if (SymGetLineFromAddr64(proc, sf.AddrPC.Offset, &lineDisp,
                                     &ln) != 0) {
                _snprintf_s(line, sizeof(line), _TRUNCATE,
                            "  #%02d %s +0x%llX rva=0x%llX  %s:%lu\n", depth,
                            si->Name, (unsigned long long)disp64,
                            (unsigned long long)(sf.AddrPC.Offset -
                                                 (uintptr_t)self_base),
                            ln.FileName, lineDisp);
            } else {
                _snprintf_s(line, sizeof(line), _TRUNCATE,
                            "  #%02d %s +0x%llX rva=0x%llX  (no line)\n",
                            depth, si->Name, (unsigned long long)disp64,
                            (unsigned long long)(sf.AddrPC.Offset -
                                                 (uintptr_t)self_base));
            }
        } else {
            _snprintf_s(line, sizeof(line), _TRUNCATE, "  #%02d [???] 0x%llX\n",
                        depth, (unsigned long long)sf.AddrPC.Offset);
        }
        DWORD w = 0;
        WriteFile(h, line, (DWORD)strlen(line), &w, nullptr);
        ++depth;
        if (sf.AddrPC.Offset == 0) break;
    }
    const char* tail = "*** end crash dump ***\n";
    DWORD w = 0;
    WriteFile(h, tail, (DWORD)strlen(tail), &w, nullptr);
    return EXCEPTION_EXECUTE_HANDLER;
}
#endif

namespace psshd {
namespace {

// libssh builds sftp_reply_version on every platform (its definition in
// sftpserver.c sits outside that file's #ifndef _WIN32 region) but declares
// it only in the private sftp_priv.h, which vcpkg does not install. The
// symbol is present in the static libssh; declare it here with matching C
// linkage so the SFTP skeleton can answer SSH_FXP_INIT.
extern "C" int sftp_reply_version(sftp_client_message client_msg);

// Same pattern again: ssh_buffer_get_ssh_string is defined in libssh's
// buffer.c (buildtree src/buffer.c:823) but its header is not installed by
// vcpkg, and the symbol is absent from the shared-library version map —
// irrelevant for the static lib we link. Needed to re-extract the directory
// handle from msg->complete_message for the readdir@openssh.com extension,
// whose handle libssh's parser skips (buildtree sftpserver.c:247-274).
extern "C" ssh_string ssh_buffer_get_ssh_string(ssh_buffer buffer);

// One open SFTP handle — tagged dir (Task 6) or file (Task 7), mirroring the
// vendor sample's struct sftp_handle (buildtree sftpserver.c:1181-1182 sets
// h->type = SFTP_FILE_HANDLE; process_close branches on the type at
// :1321-1328). Owned by Chan::sftp_handles (unique_ptr — the destructor
// FindCloses the enumeration or CloseHandles the file) AND registered in
// libssh's per-session handle table (sftp_handle_alloc) so client-returned
// handles resolve via sftp_handle(); sftp_handle_remove() unregisters on
// CLOSE. The default kind is kFile with file = INVALID_HANDLE_VALUE, so a
// half-built handle is inert and the DirEnumerator inside is default-safe.
struct SftpHandle {
    enum Kind { kDir, kFile };
    Kind kind = kFile;
    // Resolved path for audit: the directory (kDir) or the file (kFile).
    std::string path;
    // kDir only: live enumeration (idle/default-constructed for kFile).
    DirEnumerator enumeration;
    // kFile only:
    HANDLE file = INVALID_HANDLE_VALUE;  // CreateFileW handle
    bool append = false;                 // SSH_FXF_APPEND: writes forced to EOF

    SftpHandle() = default;
    SftpHandle(std::wstring dir_w, std::string dir_path)
        : kind(kDir), path(std::move(dir_path)),
          enumeration(std::move(dir_w)) {}
    ~SftpHandle() {
        if (kind == kFile && file != INVALID_HANDLE_VALUE) {
            CloseHandle(file);
        }
    }

    static std::unique_ptr<SftpHandle> make_file(HANDLE h,
                                                 std::string file_path,
                                                 bool append_flag) {
        auto sh = std::make_unique<SftpHandle>();
        sh->kind = kFile;
        sh->path = std::move(file_path);
        sh->file = h;
        sh->append = append_flag;
        return sh;
    }
};

struct Conn;

// Per-channel state. One SSH connection can carry several channels at once
// (clients multiplex short exec channels next to a long-lived shell session),
// so all per-session state lives here; Conn only owns the connection-scoped
// bits and the channel list. All libssh calls happen on the event thread;
// workers communicate through the queues and atomics below.
struct Chan {
    Conn* owner = nullptr;
    ssh_channel ch = nullptr;
    bool shell_mode = false;
    // A channel gets exactly one exec/shell request. Set on the event thread
    // when the request is accepted; a second request on the same channel must
    // be rejected rather than move-assigned over the running worker thread
    // (which would std::terminate the whole server).
    bool request_started = false;
    std::atomic<bool> closed{false};
    std::atomic<bool> work_done{false};
    std::atomic<int> exit_code{-1};
    std::atomic<bool> timed_out{false};
    // set when the peer goes away so a blocked child process is terminated
    // instead of orphaned until its natural (possibly long) end
    std::atomic<bool> abort_exec{false};
    bool exit_sent = false;

    std::mutex q_mutex;
    std::deque<std::string> q_stdout;
    std::deque<std::string> q_stderr;

    // heap shell object shared with the event thread for stdin pumping
    std::mutex shell_mutex;
    std::shared_ptr<PowerShellShell> shell;
    // partial line accumulator for shell stdin (commands arrive line-wise)
    std::string stdin_acc;

    // libssh keeps a pointer to the callback struct on the channel, so each
    // channel owns its own copy (stack would dangle after callback dispatch).
    ssh_channel_callbacks_struct cb{};

    // SFTP subsystem state. Owned exclusively by the event thread: the data
    // callback (fired from inside dopoll) only counts complete packets, and
    // the connection loop drains them. No worker thread ever touches these.
    sftp_session sftp = nullptr;
    bool sftp_active = false;
    // Complete SFTP packets proven buffered by cb_sftp_data's frame scan.
    // MANDATORY gate: sftp_packet_read does a BLOCKING ssh_channel_read
    // (sftp_common.c:79, non_blocking=0), so sftp_get_client_message may only
    // be called when the scan proves a packet is fully buffered — an ungated
    // drain-until-NULL would block the event thread on the first empty probe
    // (Task 7 S7.4 stall: coexisting exec channel never got its exit-status).
    size_t sftp_pending = 0;
    // 1 while pump_sftp holds a message consumed by sftp_get_client_message
    // but not yet decremented out of sftp_pending. The data callback can fire
    // re-entrantly DURING that window (the blocking read inside
    // sftp_get_client_message drains the socket and runs packet callbacks —
    // observed live: a CLOSE packet's callback recounted pending while a STAT
    // read was in flight, and the pump's subsequent decrement then ate the
    // recount, stranding the CLOSE with pending=0 forever; same race orphaned
    // trailing WRITEs mid-burst). The callback adds sftp_inflight to its
    // absolute recount so the in-hand message is not double-counted away.
    size_t sftp_inflight = 0;
    // Open SFTP handles (Task 6 dirs, Task 7 files): unique_ptr owners of
    // SftpHandle; libssh's per-session handle table holds the same raw
    // pointers for client-handle lookup. Cleared in reap_chan so FindClose/
    // CloseHandle run even when the client never sent CLOSE (or vanished).
    std::vector<std::unique_ptr<SftpHandle>> sftp_handles;

    std::thread worker;
};

struct Conn {
    std::string state_dir;
    std::string authz_path;
    std::string audit_path;
    long long exec_timeout_ms = 120000;

    // Idle reclaim: a connection with no open channels (never opened one, or
    // all closed) survives idle_grace_ms so multiplexed clients can open the
    // next channel; expiry closes it and audits conn_closed_idle. Any open
    // channel revives the timer. Override for tests: PS_SSHD_IDLE_GRACE_MS
    // (cmd_serve). idle_since_ms < 0 = timer not running.
    long long idle_grace_ms = 60000;
    long long idle_since_ms = -1;

    std::string auth_user;

    // True once a key has actually authenticated (SSH_PUBLICKEY_STATE_VALID
    // success). Pre-auth disconnects are audited as conn_preauth_failed, not
    // as ordinary session closes (S5, audit cycle 1).
    bool authed = false;

    // True once auth_state_unreadable has been audited on this connection. The
    // trust file being unreadable denies every key (fail closed) and each
    // denial also audits auth_key_unknown; auditing the state on every attempt
    // would double the trail for a brute force against a broken trust file.
    // One state event per connection carries the evidence; the per-attempt
    // events keep the attempt count. Same one-shot shape as audit.cpp's
    // rotation_warned.
    bool authz_state_audited = false;

    // SFTP home directory for this connection: the directory holding the
    // authorized_keys file that authenticated it (documented mapping; see
    // sftp_path.h). '.' and '' resolve here.
    std::string sftp_home;

    std::vector<std::shared_ptr<Chan>> chans;

    // libssh keeps pointers into channel callback structs; they must outlive
    // the call that set them, so one callback struct lives per channel.
    // (Created per channel in cb_channel_open from a Conn-owned template.)
};

// ---- helpers ----------------------------------------------------------------

// sha256 hex of every authorized blob, so auth is a set lookup, not a rescan.
// `readable` (when non-null) reports whether the trust file could be read at
// all: a missing/unreadable authorized_keys is forensically distinct from a
// file that parses to zero keys — both deny, but only one is a broken trust
// state, and the auth callback needs to say which (audit_state_unreadable).
static std::vector<std::pair<std::string, std::string>> load_authorized_hashes(
    const std::string& path, bool* readable) {
    std::vector<std::pair<std::string, std::string>> out;
    if (readable) *readable = false;
    std::string text;
    if (!read_file(path, text)) return out;
    if (readable) *readable = true;
    for (const AuthorizedKey& k : parse_authorized_keys(text)) {
        std::vector<unsigned char> blob = base64_decode(k.blob_b64);
        std::string raw(blob.begin(), blob.end());
        out.emplace_back(sha256_hex(raw), k.comment.empty() ? std::string("(no comment)") : k.comment);
    }
    return out;
}

static std::string hash_to_hex(const unsigned char* hash, size_t len) {
    static const char* hex = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(hex[hash[i] >> 4]);
        out.push_back(hex[hash[i] & 15]);
    }
    return out;
}

static void audit(Conn& conn, const std::string& event, const AuditFields& fields) {
    AuditFields all = fields;
    bool has_user = false;
    for (const auto& kv : all) {
        if (kv.first == "user") { has_user = true; break; }
    }
    // Events that carry their own "user" (auth attempts) keep it; everything
    // else is attributed to the authenticated user, once known.
    if (!has_user) all.insert(all.begin(), {"user", conn.auth_user});
    audit_append(conn.audit_path, event, all);
}

// Directory containing a file path (UTF-8, Windows separators).
static std::string parent_dir_of(const std::string& path) {
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) return std::string();
    if (pos == 0) return path.substr(0, 1);
    return path.substr(0, pos);
}

// ---- auth -------------------------------------------------------------------
static int cb_auth_none(ssh_session, const char*, void* userdata) {
    (void)userdata;
    return SSH_AUTH_DENIED;
}

static int cb_auth_password(ssh_session, const char*, const char*, void* userdata) {
    Conn* conn = static_cast<Conn*>(userdata);
    audit(*conn, "auth_password_denied", {});
    return SSH_AUTH_DENIED; // passwords are never the door on ps-sshd
}

static int cb_auth_pubkey(ssh_session, const char* user, struct ssh_key_struct* pubkey,
                          char signature_state, void* userdata) {
    Conn* conn = static_cast<Conn*>(userdata);
    unsigned char* hash = nullptr;
    size_t hlen = 0;
    if (ssh_get_publickey_hash(pubkey, SSH_PUBLICKEY_HASH_SHA256, &hash, &hlen) != SSH_OK) {
        audit(*conn, "auth_hash_failed", {{"user", user ? user : ""}});
        return SSH_AUTH_DENIED;
    }
    std::string hex = hash_to_hex(hash, hlen);
    const char* event = nullptr;
    bool authorized = false;
    std::string key_comment;
    bool authz_readable = false;
    const auto authorized_hashes = load_authorized_hashes(conn->authz_path, &authz_readable);
    if (!authz_readable) {
        // Fail closed exactly as before — an unreadable trust state denies
        // every key — but say so in the trail: "no keys match" and "the trust
        // file is gone/unreadable" are different incidents, and the old code
        // reported both as auth_key_unknown. Once per connection, not once per
        // attempt: a brute force against a broken trust file would otherwise
        // emit this alongside every auth_key_unknown (two events per attempt).
        // The first event carries the same user + key-hash evidence; the
        // per-attempt auth_key_unknown events keep the attempt count either
        // way, and denial behaviour is unchanged.
        if (!conn->authz_state_audited) {
            conn->authz_state_audited = true;
            audit(*conn, "auth_state_unreadable",
                  {{"user", user ? user : ""}, {"key_sha256", hex}});
        }
    }
    for (const auto& entry : authorized_hashes) {
        if (entry.first == hex) {
            authorized = true;
            key_comment = entry.second;
            break;
        }
    }
    if (signature_state == SSH_PUBLICKEY_STATE_NONE) {
        // probe: SUCCESS here means PK_OK ("key acceptable, sign it"), not
        // authentication; anything else ends the attempt for this key.
        event = authorized ? "auth_probe_ok" : "auth_probe_rejected";
    } else if (signature_state == SSH_PUBLICKEY_STATE_VALID) {
        event = authorized ? "auth_success" : "auth_key_unknown";
    } else {
        event = "auth_state_rejected";
    }
    // Per-attempt identity rides on the event itself. auth_user is only set
    // once a key is authorized (later session events need it), so failed and
    // successful attempts never overwrite each other's attribution.
    audit(*conn, event, {{"user", user ? user : ""},
                         {"key_sha256", hex},
                         {"key_comment", key_comment},
                         {"state", std::to_string(signature_state)}});
    if (!authorized) return SSH_AUTH_DENIED;
    if (conn->auth_user.empty()) conn->auth_user = user ? user : "";
    // NONE + authorized => PK_OK (client will sign); VALID + authorized => real auth.
    if (signature_state == SSH_PUBLICKEY_STATE_NONE || signature_state == SSH_PUBLICKEY_STATE_VALID) {
        // S5: only a signed (VALID) success counts as authenticated; a probe
        // that never signs keeps the connection "pre-auth" for disconnect audit.
        if (signature_state == SSH_PUBLICKEY_STATE_VALID) conn->authed = true;
        return SSH_AUTH_SUCCESS;
    }
    return SSH_AUTH_DENIED;
}

// ---- channel events ---------------------------------------------------------
// Terminate a channel's child powershell so a torn-down session does not
// leave it running until its own (possibly long) natural end.
static void reap_chan(Chan* c) {
    c->abort_exec.store(true);
    // Close every still-open handle before the sftp session (and its handle
    // table) goes away: a client that never sent CLOSE — or vanished — must
    // not leak FindFirstFile/CRFile handles (Task 6; file handles Task 7).
    c->sftp_handles.clear();
    // SFTP teardown: free the libssh sftp session (frees its request queue
    // and packet buffers; it does not own the channel or transport). Event
    // thread only — no worker ever touches sftp state.
    if (c->sftp) {
        sftp_server_free(c->sftp);
        c->sftp = nullptr;
    }
    c->sftp_active = false;
    c->sftp_pending = 0;
    c->sftp_inflight = 0;
    std::shared_ptr<PowerShellShell> shell;
    {
        std::lock_guard<std::mutex> guard(c->shell_mutex);
        shell = c->shell;
    }
    if (shell) shell->kill();
}

static void cb_channel_eof(ssh_session, ssh_channel, void* userdata) {
    Chan* c = static_cast<Chan*>(userdata);
    if (c->sftp_active) {
        // The sftp client finished (sent CHANNEL_EOF). Report exit status 0
        // FIRST, then acknowledge by closing the channel: clients that read
        // the channel's exit status (OpenSSH scp in SFTP mode — QW-29: it
        // printed "Exit status -1" and exited 1 on fully successful
        // transfers because none was ever sent) see success, and peer
        // tunnels (e.g. OpenSSH's ssh.exe -s) get their CHANNEL_CLOSE so
        // the connection tears down. Ordering matches the exec path
        // (exit-status -> eof -> close, see the work_done drain below);
        // libssh ssh_channel_request_send_exit_status packs uint32 and
        // sends channel request "exit-status" (RFC 4254 6.10,
        // channels.c). Reap here as well so the sftp session is freed even
        // if the peer never sends CHANNEL_CLOSE afterwards.
        if (!c->exit_sent) {
            c->exit_sent = true;
            ssh_channel_request_send_exit_status(c->ch, 0);
        }
        ssh_channel_send_eof(c->ch);
        ssh_channel_close(c->ch);
        c->closed.store(true);
        reap_chan(c);
        return;
    }
    std::lock_guard<std::mutex> guard(c->shell_mutex);
    if (!c->shell) return;
    // A partial line still buffered at EOF is input the client meant to send;
    // hand it to the child (terminated) before closing its stdin.
    if (!c->stdin_acc.empty()) {
        c->shell->write(c->stdin_acc + "\n");
        c->stdin_acc.clear();
    }
    c->shell->close_stdin();
}

static void cb_channel_close(ssh_session, ssh_channel, void* userdata) {
    Chan* c = static_cast<Chan*>(userdata);
    c->closed.store(true);
    reap_chan(c);
}

static int cb_pty_request(ssh_session, ssh_channel, const char*, int, int, int, int, void*) {
    return 0; // accepted; powershell runs line-oriented regardless
}

// ---- exec worker ------------------------------------------------------------
static void exec_worker(Chan* c, std::string command) {
    ExecResult r = run_powershell_exec(command, c->owner->exec_timeout_ms, &c->abort_exec);
    if (r.aborted) {
        // peer gone; nothing left to deliver
        c->exit_code = -1;
        c->work_done = true;
        return;
    }
    if (r.stdout_truncated || r.stderr_truncated) {
        // S3 (audit cycle 1, F3): a per-stream cap fired. The delivered text
        // carries the in-stream marker; the exit code is deliberately UNAFFECTED
        // (the command ran to its real status). Audit the loss so truncation is
        // never silent — dropped_bytes counts what the cap discarded.
        // Cycle-2 F-T12-2 ruling: ONE line per truncated stream, each with its
        // own stream name and dropped_bytes (no merged "stdout+stderr" line).
        for (const AuditFields& line : exec_truncation_audit_lines(r.stdout_truncated, r.stdout_dropped_bytes,
                                                                   r.stderr_truncated, r.stderr_dropped_bytes,
                                                                   kExecStreamCapBytes)) {
            audit(*c->owner, "exec_output_truncated", line);
        }
    }
    {
        std::lock_guard<std::mutex> guard(c->q_mutex);
        c->q_stdout.push_back(r.stdout_text);
        c->q_stderr.push_back(r.stderr_text);
    }
    if (!r.started) {
        std::lock_guard<std::mutex> guard(c->q_mutex);
        c->q_stderr.push_back("ps-sshd: failed to launch powershell.exe\r\n");
        c->exit_code = 127;
    } else if (r.timed_out) {
        std::lock_guard<std::mutex> guard(c->q_mutex);
        c->q_stderr.push_back("ps-sshd: command timed out and was terminated\r\n");
        c->exit_code = 124;
        c->timed_out = true;
    } else {
        c->exit_code = r.exit_code;
    }
    c->work_done = true;
}

static int cb_exec_request(ssh_session, ssh_channel, const char* command, void* userdata) {
    Chan* c = static_cast<Chan*>(userdata);
    if (c->request_started) {
        // libssh forwards every request on the channel; a second exec must not
        // clobber c->worker (move-assign over a joinable std::thread aborts
        // the process). Vendored libssh contract: 0 accepts, non-zero denies
        // (messages.c replies failure for non-zero and stays alive).
        audit(*c->owner, "channel_request_rejected", {{"kind", "exec"}});
        return 1;
    }
    c->request_started = true;
    audit(*c->owner, "exec_request", {{"command", command ? command : ""}});
    c->worker = std::thread(exec_worker, c, std::string(command ? command : ""));
    return 0;
}

// ---- shell worker -----------------------------------------------------------
static void shell_worker(Chan* c) {
    auto shell = std::make_shared<PowerShellShell>();
    // PS 5.1 writes redirected stderr as CLIXML / _xHHHH_ escapes; flatten it
    // per chunk. The decoder is used from the single stderr pump thread only.
    auto decoder = std::make_shared<ShellStderrDecoder>();
    std::string err;
    bool ok = shell->start(
        [c](const std::string& chunk) {
            std::lock_guard<std::mutex> guard(c->q_mutex);
            c->q_stdout.push_back(chunk);
        },
        [c, decoder](const std::string& chunk) {
            std::string out = decoder->feed(chunk);
            if (out.empty()) return;
            std::lock_guard<std::mutex> guard(c->q_mutex);
            c->q_stderr.push_back(std::move(out));
        },
        err);
    if (!ok) {
        std::lock_guard<std::mutex> guard(c->q_mutex);
        c->q_stderr.push_back("ps-sshd: failed to start powershell: " + err + "\r\n");
        c->exit_code = 127;
        c->work_done = true;
        return;
    }
    {
        std::lock_guard<std::mutex> guard(c->shell_mutex);
        if (c->closed.load()) {
            // peer vanished while we were starting: do not leave it orphaned
            shell->kill();
            c->work_done = true;
            return;
        }
        c->shell = shell;
    }
    while (!shell->exited()) Sleep(20);
    c->exit_code = shell->exit_code();
    // Join both pump threads explicitly (kill() is idempotent) so the decoder
    // flush below sees every delivery, then release the Chan reference.
    shell->kill();
    {
        std::lock_guard<std::mutex> guard(c->shell_mutex);
        if (c->shell) c->shell.reset();
    }
    std::string tail = decoder->flush();
    if (!tail.empty()) {
        std::lock_guard<std::mutex> guard(c->q_mutex);
        c->q_stderr.push_back(std::move(tail));
    }
    c->work_done = true;
}

static int cb_shell_request(ssh_session, ssh_channel, void* userdata) {
    Chan* c = static_cast<Chan*>(userdata);
    if (c->request_started) {
        // See cb_exec_request: one exec/shell request per channel, ever.
        audit(*c->owner, "channel_request_rejected", {{"kind", "shell"}});
        return 1;
    }
    c->request_started = true;
    audit(*c->owner, "shell_request", {});
    c->shell_mode = true;
    c->worker = std::thread(shell_worker, c);
    return 0;
}

// ---- sftp subsystem -----------------------------------------------------------
// Design (see DESIGN.md): the event thread owns dopoll; libssh pushes channel
// data to registered callbacks from inside dopoll (channels.c channel_rcv_data
// buffers the data first, then invokes channel_data_function with the whole
// unconsumed buffer). Our data callback therefore NEVER consumes bytes here —
// consuming inside the callback would double-advance the buffer, because
// libssh itself calls ssh_buffer_pass_bytes with our return value afterwards
// (channels.c:711-724). Instead it validates frame framing and records how
// many complete packets the buffer holds (an absolute census, since the scan
// covers the whole unconsumed buffer). The connection loop then drains exactly
// that many packets with sftp_get_client_message between dopoll passes (see
// pump_sftp). The census is load-bearing, not an optimization: every
// sftp_get_client_message ends in a BLOCKING ssh_channel_read
// (sftp_common.c:79), so it must only run when a full packet is known to be
// buffered. Gated that way, the internal read sees buffered data and never
// touches the socket: an idle sftp channel costs nothing and cannot starve
// exec/shell channels on the same connection. No new threads; the connection
// thread remains the only thread touching the session.

static int cb_subsystem_request(ssh_session session, ssh_channel channel,
                                const char* subsystem, void* userdata) {
    Chan* c = static_cast<Chan*>(userdata);
    const std::string name = subsystem ? subsystem : "";
    // Contract (callbacks.h): 0 accepts, 1 denies the request.
    if (name == "sftp" && !c->sftp_active) {
        c->sftp = sftp_server_new(session, channel);
        if (!c->sftp) {
            audit(*c->owner, "subsystem_open_failed", {{"subsystem", name}});
            return 1;
        }
        c->sftp_active = true;
        audit(*c->owner, "subsystem_open", {{"subsystem", name}});
        return 0;
    }
    audit(*c->owner, "subsystem_rejected", {{"subsystem", name}});
    return 1;
}

static int cb_sftp_data(ssh_session, ssh_channel, void* data, uint32_t len,
                        int is_stderr, void* userdata) {
    Chan* c = static_cast<Chan*>(userdata);
    if (!c->sftp_active || is_stderr) return 0;
    // Framing sanity + buffered-packet census for the pump gate. The scan
    // covers the channel's entire unconsumed buffer, so this is an absolute
    // count, not an increment — repeated callbacks converge. sftp_inflight
    // adds back the message pump_sftp holds mid-iteration: this callback can
    // re-enter while that message is in hand (the blocking read inside
    // sftp_get_client_message drains the socket), and without the add-back
    // pump's decrement would eat this recount and strand buffered packets
    // (Task 7 stalled-tail / stranded-CLOSE diagnosis). Returning 0 is
    // deliberate: libssh consumes the buffer through the read path
    // (sftp_get_client_message -> ssh_channel_read), and a positive return
    // here would double-advance it (channels.c:711-724 passes only `rest`
    // bytes and grows the window).
    const FrameScan scan =
        sftp_scan_frames(static_cast<const uint8_t*>(data), len);
    if (scan.malformed) {
        audit(*c->owner, "sftp_protocol_error",
              {{"detail", "invalid packet length"}});
        c->sftp_pending = 0;
        ssh_channel_send_eof(c->ch);
        ssh_channel_close(c->ch);
        return 0;
    }
    c->sftp_pending = scan.packets + c->sftp_inflight;
    return 0;
}

// ---- sftp op helpers (Task 6: directory-listing op set) --------------------

// Audits one SFTP operation (Task 6 S6.4, extended by Task 7 S7.3, Task 8
// defect D1): event "sftp_op" carrying the op name, the path (bounded by
// sftp_truncate_for_audit), the SSH_FX status value, an error STRING for
// non-normal statuses (explicit detail > Win32 message > fx name — see
// sftp_audit_err_detail, bounded like the path), and — for READ/WRITE — the
// payload size in bytes. The bytes field is bounded by construction: READs
// cap at kSftpReadCap and WRITEs at the 256 MiB framing limit
// (sftp_common.c:40).
static void audit_sftp_op(Conn& owner, const std::string& op,
                          const std::string& path, uint32_t fx,
                          uint32_t win32_error = 0, long long bytes = -1,
                          const std::string& detail = "") {
    const std::string err = sftp_audit_err_detail(fx, win32_error, detail);
    AuditFields fields = {
        {"op", op},
        {"path", sftp_truncate_for_audit(path)},
        {"status", std::to_string(fx)},
        {"err", err.empty() ? err : sftp_truncate_for_audit(err)}};
    if (bytes >= 0) {
        fields.push_back({"bytes", std::to_string(bytes)});
    }
    audit(owner, "sftp_op", fields);
}

// One READDIR pass: up to kReaddirBatch NAME entries with attributes, or
// SSH_FX_EOF when the enumeration is exhausted (vendor parity — libssh's
// process_readdir replies SSH_FX_EOF when a pass yields nothing). Stack
// attribute objects are legal because sftp_reply_names_add serializes each
// entry into the reply buffer immediately (the vendor does the same).
static void sftp_readdir_batch(Chan& c, sftp_client_message msg,
                               SftpHandle* dh) {
    std::vector<SftpDirEntry> entries;
    if (!dh->enumeration.next_batch(entries, DirEnumerator::kReaddirBatch)) {
        const uint32_t fx = sftp_fx_from_win32_error(dh->enumeration.error_code());
        audit_sftp_op(*c.owner, "readdir", dh->path, fx,
                      dh->enumeration.error_code());
        sftp_reply_status(msg, fx, "directory read failed");
        return;
    }
    if (entries.empty()) {
        audit_sftp_op(*c.owner, "readdir", dh->path, SSH_FX_EOF);
        sftp_reply_status(msg, SSH_FX_EOF, nullptr);
        return;
    }
    for (const SftpDirEntry& entry : entries) {
        struct sftp_attributes_struct attr{};
        attr.flags = sftp_attr_flags();
        attr.type = sftp_type_for(entry.info);
        attr.size = entry.info.size;
        attr.permissions = sftp_permissions_for(entry.info);
        attr.atime = static_cast<uint32_t>(
            sftp_filetime_to_epoch(entry.info.last_access_filetime));
        attr.mtime = static_cast<uint32_t>(
            sftp_filetime_to_epoch(entry.info.last_write_filetime));
        const std::string long_name = sftp_long_name(entry.name, entry.info);
        if (sftp_reply_names_add(msg, entry.name.c_str(), long_name.c_str(),
                                 &attr) != 0) {
            // Vendor parity: skip the failed entry, keep the batch going.
            audit(*c.owner, "sftp_error",
                  {{"detail", "readdir entry add failed"}});
        }
    }
    sftp_reply_names(msg);
    audit_sftp_op(*c.owner, "readdir", dh->path, SSH_FX_OK);
}

// Builds the SSH_FILEXFER attribute set from FileEntryInfo and sends the
// SSH_FXP_ATTR reply (Task 7: shared by STAT/LSTAT and FSTAT).
static int sftp_reply_attributes(sftp_client_message msg,
                                 const FileEntryInfo& info) {
    struct sftp_attributes_struct attr{};
    attr.flags = sftp_attr_flags();
    attr.type = sftp_type_for(info);
    attr.size = info.size;
    attr.permissions = sftp_permissions_for(info);
    attr.atime = static_cast<uint32_t>(
        sftp_filetime_to_epoch(info.last_access_filetime));
    attr.mtime = static_cast<uint32_t>(
        sftp_filetime_to_epoch(info.last_write_filetime));
    return sftp_reply_attr(msg, &attr);
}

// Resolves msg->handle to an open FILE handle (Task 7). Unknown handles and
// wrong-typed ones (e.g. READ on a directory handle) both answer
// SSH_FX_INVALID_HANDLE — vendor parity: process_read/process_write check
// h->type and reply INVALID_HANDLE when it is not a file handle
// (buildtree sftpserver.c:1213-1221 and :1271-1279). Returns nullptr after
// sending the reply.
static SftpHandle* sftp_file_handle(Chan& c, sftp_client_message msg,
                                    const char* op_name) {
    SftpHandle* sh =
        static_cast<SftpHandle*>(sftp_handle(c.sftp, msg->handle));
    if (sh == nullptr || sh->kind != SftpHandle::kFile ||
        sh->file == INVALID_HANDLE_VALUE) {
        audit_sftp_op(*c.owner, op_name, "-", SSH_FX_INVALID_HANDLE);
        sftp_reply_status(msg, SSH_FX_INVALID_HANDLE, "invalid handle");
        return nullptr;
    }
    return sh;
}

// SSH_FXP_STAT / SSH_FXP_LSTAT (Task 8 S8.2 reparse ruling): LSTAT reports
// the entry as stored — reparse points carry FILE_ATTRIBUTE_REPARSE_POINT and
// surface as SSH_FILEXFER_TYPE_SYMLINK with the 'l' longname bit and the
// 0120777 symlink permissions (IFT_LNK, sftp_ops.cpp). STAT follows reparse
// points: when the entry is one, open the TARGET (CreateFileW resolves
// reparse points by default; FILE_FLAG_BACKUP_SEMANTICS extends that to
// directories, so no OPEN_REPARSE_POINT flag anywhere) and report the
// target's attributes — spec-correct stat semantics. A dangling link fails
// the follow with the underlying error (POSIX: stat on a dangling symlink ->
// ENOENT). Destructive ops never traverse a reparse point — they delete or
// rename the LINK only (MKDIR/RMDIR/REMOVE/RENAME cases below).
static void sftp_stat_one(Chan& c, sftp_client_message msg,
                          const std::string& op_name, bool follow) {
    const char* raw = sftp_client_message_get_filename(msg);
    const std::string request = raw ? raw : "";
    const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
    if (!rp.ok) {
        audit_sftp_op(*c.owner, op_name, request, SSH_FX_FAILURE, 0, -1,
                      rp.error);
        sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
        return;
    }
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    const std::wstring target = utf8_to_wide(rp.path);
    // GetFileAttributesExW (not FindFirstFileW): stat needs the entry's own
    // attributes, and Ex accepts bare drive roots ("C:\") that Find* rejects
    // with ERROR_FILE_NOT_FOUND (observed in the Task 6 battery, audit.log).
    // Ex reports reparse points as stored (do NOT follow), which is exactly
    // what the LSTAT branch and the STAT follow-detection both need.
    if (!GetFileAttributesExW(target.c_str(), GetFileExInfoStandard, &fad)) {
        const DWORD err = GetLastError();
        const uint32_t fx = sftp_fx_from_win32_error(err);
        audit_sftp_op(*c.owner, op_name, rp.path, fx, err);
        sftp_reply_status(msg, fx, "stat failed");
        return;
    }
    FileEntryInfo info = sftp_entry_info_from_win32(
        fad.dwFileAttributes, fad.nFileSizeHigh, fad.nFileSizeLow,
        fad.ftLastWriteTime.dwHighDateTime, fad.ftLastWriteTime.dwLowDateTime,
        fad.ftLastAccessTime.dwHighDateTime, fad.ftLastAccessTime.dwLowDateTime);
    if (follow && info.is_reparse_point) {
        // Zero access is enough to resolve the link; share modes match the
        // OPEN path so a live file stays usable while we stat it.
        const HANDLE link_target = CreateFileW(
            target.c_str(), 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if (link_target == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, op_name, rp.path, fx, err);
            sftp_reply_status(msg, fx, "stat failed");
            return;
        }
        BY_HANDLE_FILE_INFORMATION bi{};
        const BOOL got = GetFileInformationByHandle(link_target, &bi);
        const DWORD err = got ? 0 : GetLastError();
        CloseHandle(link_target);
        if (!got) {
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, op_name, rp.path, fx, err);
            sftp_reply_status(msg, fx, "stat failed");
            return;
        }
        info = sftp_entry_info_from_win32(
            bi.dwFileAttributes, bi.nFileSizeHigh, bi.nFileSizeLow,
            bi.ftLastWriteTime.dwHighDateTime, bi.ftLastWriteTime.dwLowDateTime,
            bi.ftLastAccessTime.dwHighDateTime, bi.ftLastAccessTime.dwLowDateTime);
    }
    if (sftp_reply_attributes(msg, info) != 0) {
        audit(*c.owner, "sftp_error", {{"detail", "stat reply failed"}});
        return;
    }
    audit_sftp_op(*c.owner, op_name, rp.path, SSH_FX_OK);
}

static void sftp_dispatch(Chan& c, sftp_client_message msg) {
    switch (sftp_client_message_get_type(msg)) {
    case SSH_FXP_INIT: {
        // Version negotiation (Task 6 S6.2), with vendor citations: libssh
        // answers SSH_FXP_VERSION with min(client_version, LIBSFTP_VERSION);
        // LIBSFTP_VERSION is 3 (vendored sftp.h:67) and the MIN lives in
        // sftp_reply_version (buildtree sftpserver.c:837, quoting
        // draft-spaghetti-sshm-filexfer-00 §4: "the lowest of its own and
        // the client's version number"). OpenSSH-family clients propose 3,
        // so the negotiated version is 3 — which makes every Phase 1 op
        // legal: CLOSE(4), LSTAT(7), OPENDIR(11), READDIR(12), REALPATH(16),
        // STAT(17) (opcode table: vendored sftp.h:1338-1356; STAT/REALPATH
        // are v3-era additions, the rest core since v2). EXTENDED(200) is a
        // later-version opcode that spec-strict v3 clients never send; we
        // still answer "readdir@openssh.com" opportunistically (see below).
        // sftp_reply_version rejects duplicate INIT itself.
        if (sftp_reply_version(msg) != 0) {
            audit(*c.owner, "sftp_error", {{"detail", "version reply failed"}});
        }
        break;
    }
    case SSH_FXP_REALPATH: {
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp =
            sftp_resolve_path(request, c.owner->sftp_home);
        if (rp.ok) {
            audit_sftp_op(*c.owner, "realpath", rp.path, SSH_FX_OK);
            sftp_reply_name(msg, rp.path.c_str(), nullptr);
        } else {
            audit_sftp_op(*c.owner, "realpath", request, SSH_FX_FAILURE, 0,
                          -1, rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
        }
        break;
    }
    case SSH_FXP_OPENDIR: {
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
        if (!rp.ok) {
            audit_sftp_op(*c.owner, "opendir", request, SSH_FX_FAILURE, 0,
                          -1, rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
            break;
        }
        const DWORD attrs = GetFileAttributesW(utf8_to_wide(rp.path).c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "opendir", rp.path, fx, err);
            sftp_reply_status(msg, fx, "open failed");
            break;
        }
        if ((attrs & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            // Opening a non-directory: clean SSH_FX_FAILURE (the spec has no
            // dedicated code for this; never a hang, never OP_UNSUPPORTED).
            audit_sftp_op(*c.owner, "opendir", rp.path, SSH_FX_FAILURE);
            sftp_reply_status(msg, SSH_FX_FAILURE, "not a directory");
            break;
        }
        auto dh = std::make_unique<SftpHandle>(utf8_to_wide(rp.path), rp.path);
        if (dh->enumeration.open_failed()) {
            const uint32_t fx =
                sftp_fx_from_win32_error(dh->enumeration.open_error());
            audit_sftp_op(*c.owner, "opendir", rp.path, fx,
                          dh->enumeration.open_error());
            sftp_reply_status(msg, fx, "open failed");
            break;
        }
        ssh_string handle_s = sftp_handle_alloc(c.sftp, dh.get());
        if (handle_s == nullptr) {
            audit_sftp_op(*c.owner, "opendir", rp.path, SSH_FX_FAILURE);
            sftp_reply_status(msg, SSH_FX_FAILURE, "failed to allocate handle");
            break;
        }
        c.sftp_handles.push_back(std::move(dh));
        sftp_reply_handle(msg, handle_s);
        ssh_string_free(handle_s);
        audit_sftp_op(*c.owner, "opendir", rp.path, SSH_FX_OK);
        break;
    }
    // ---- Task 7 (S7.2): the file data path ----
    case SSH_FXP_OPEN: {
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
        if (!rp.ok) {
            audit_sftp_op(*c.owner, "open", request, SSH_FX_FAILURE, 0, -1,
                          rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
            break;
        }
        // Flag translation is pure and unit-tested (sftp_ops.h SftpOpenPlan;
        // vendor ladder sftpserver.c:1135-1161). The requested creation mode
        // (msg->attr->permissions) is accepted and ignored: Windows ACLs come
        // from the default security descriptor, not an SFTP mode word.
        const SftpOpenPlan plan = sftp_open_plan(msg->flags);
        if (!plan.ok) {
            audit_sftp_op(*c.owner, "open", rp.path, plan.fx);
            sftp_reply_status(msg, plan.fx, plan.message);
            break;
        }
        // Share mode always allows concurrent readers/writers/deleters: the
        // Task 7 battery opens two handles on one file and interleaves writes.
        const HANDLE file = CreateFileW(
            utf8_to_wide(rp.path).c_str(), plan.access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            plan.creation, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "open", rp.path, fx, err);
            sftp_reply_status(msg, fx, "open failed");
            break;
        }
        auto sh = SftpHandle::make_file(file, rp.path, plan.append);
        ssh_string handle_s = sftp_handle_alloc(c.sftp, sh.get());
        if (handle_s == nullptr) {
            // No CloseHandle here: sh owns the handle and its destructor
            // (SftpHandle::~SftpHandle) closes it exactly once when sh leaves
            // scope via this break. A manual CloseHandle on this path would
            // double-close the same value — the OPENDIR path above never does.
            audit_sftp_op(*c.owner, "open", rp.path, SSH_FX_FAILURE);
            sftp_reply_status(msg, SSH_FX_FAILURE, "failed to allocate handle");
            break;
        }
        c.sftp_handles.push_back(std::move(sh));
        sftp_reply_handle(msg, handle_s);
        ssh_string_free(handle_s);
        audit_sftp_op(*c.owner, "open", rp.path, SSH_FX_OK);
        break;
    }
    case SSH_FXP_READ: {
        SftpHandle* sh = sftp_file_handle(c, msg, "read");
        if (sh == nullptr) break;
        // Honour the client's length, capped server-side (kSftpReadCap):
        // short reads are protocol-legal and ssh2 loops on them
        // (SFTP.js:575-586). The vendor sample is uncapped (sftpserver.c:
        // 1232 malloc of client_msg->len) but rejects lengths above
        // MAX_PACKET_LEN-1024 outright (:151-157).
        const uint32_t want =
            static_cast<uint32_t>(std::min<uint64_t>(msg->len, kSftpReadCap));
        std::vector<char> buffer(want > 0 ? want : 1);
        LARGE_INTEGER offset;
        offset.QuadPart = static_cast<LONGLONG>(msg->offset);
        // The offset is authoritative per request (the client tracks
        // position); SetFilePointerEx repositions this handle's file pointer
        // per read, so two handles on one file keep independent offsets.
        // (SetFilePointerEx over OVERLAPPED: the pump is synchronous on the
        // event thread per the S6.5 policy — no completion plumbing needed.)
        if (!SetFilePointerEx(sh->file, offset, nullptr, FILE_BEGIN)) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "read", sh->path, fx, err);
            sftp_reply_status(msg, fx, "read failed");
            break;
        }
        DWORD got = 0;
        if (!ReadFile(sh->file, buffer.data(), want, &got, nullptr)) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "read", sh->path, fx, err);
            sftp_reply_status(msg, fx, "read failed");
            break;
        }
        if (got == 0) {
            // At/after EOF — vendor parity (sftpserver.c:1245-1249 replies
            // SSH_FX_EOF when a read yields nothing).
            audit_sftp_op(*c.owner, "read", sh->path, SSH_FX_EOF, 0, 0);
            sftp_reply_status(msg, SSH_FX_EOF, nullptr);
            break;
        }
        audit_sftp_op(*c.owner, "read", sh->path, SSH_FX_OK, 0,
                      static_cast<long long>(got));
        if (sftp_reply_data(msg, buffer.data(), static_cast<int>(got)) != 0) {
            audit(*c.owner, "sftp_error", {{"detail", "read reply failed"}});
        }
        break;
    }
    case SSH_FXP_WRITE: {
        SftpHandle* sh = sftp_file_handle(c, msg, "write");
        if (sh == nullptr) break;
        ssh_string data = msg->data;  // public field (installed sftp.h:160)
        const char* bytes = data ? ssh_string_get_char(data) : nullptr;
        const uint32_t len = data ? ssh_string_len(data) : 0;
        if (data == nullptr || (len > 0 && bytes == nullptr)) {
            audit_sftp_op(*c.owner, "write", sh->path, SSH_FX_FAILURE);
            sftp_reply_status(msg, SSH_FX_FAILURE, "malformed write");
            break;
        }
        LARGE_INTEGER offset;
        if (sh->append) {
            // APPEND handles: every write lands at EOF. FILE_APPEND_DATA
            // already pins writes there; the explicit seek-to-end is
            // belt-and-suspenders and keeps the intent auditable. The
            // client's offset is ignored on purpose (POSIX O_APPEND
            // semantics — the vendor relies on the same, sftpserver.c:
            // 1144-1146).
            offset.QuadPart = 0;
            if (!SetFilePointerEx(sh->file, offset, nullptr, FILE_END)) {
                const DWORD err = GetLastError();
                audit_sftp_op(*c.owner, "write", sh->path, SSH_FX_FAILURE,
                              err);
                sftp_reply_status(msg, SSH_FX_FAILURE, "write failed");
                break;
            }
        } else {
            offset.QuadPart = static_cast<LONGLONG>(msg->offset);
            if (!SetFilePointerEx(sh->file, offset, nullptr, FILE_BEGIN)) {
                // Vendor parity: seek failure -> SSH_FX_FAILURE
                // (sftpserver.c:1285-1290).
                const DWORD err = GetLastError();
                audit_sftp_op(*c.owner, "write", sh->path, SSH_FX_FAILURE,
                              err);
                sftp_reply_status(msg, SSH_FX_FAILURE, "write failed");
                break;
            }
        }
        // Writing past EOF grows the file; NTFS zero-fills the hole (verified
        // in the Task 7 battery). No server-side write cap: the 256 MiB frame
        // bound (sftp_common.c:40) already applies.
        DWORD written = 0;
        const BOOL ok =
            len == 0 ? TRUE : WriteFile(sh->file, bytes, len, &written, nullptr);
        if (!ok || written != len) {
            // Vendor parity: short/failed write -> SSH_FX_FAILURE "Write
            // error" (sftpserver.c:1293-1296).
            if (ok) {
                // WriteFile returned TRUE but wrote fewer bytes than
                // requested: the OS reported NO error, so there is nothing
                // to capture. Do NOT synthesise ERROR_WRITE_FAULT (29) —
                // it would read as a measured code in the trail. State
                // what was observed instead.
                audit_sftp_op(*c.owner, "write", sh->path, SSH_FX_FAILURE, 0,
                              -1, "short_write=" + std::to_string(written) +
                                      "/" + std::to_string(len));
            } else {
                audit_sftp_op(*c.owner, "write", sh->path, SSH_FX_FAILURE,
                              GetLastError());
            }
            sftp_reply_status(msg, SSH_FX_FAILURE, "Write error");
            break;
        }
        audit_sftp_op(*c.owner, "write", sh->path, SSH_FX_OK, 0,
                      static_cast<long long>(len));
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    case SSH_FXP_FSTAT: {
        // The vendor sample does not implement FSTAT at all (process_unsup-
        // ported, sftpserver.c:1091); this is a value-add with live-attribute
        // semantics: file handles stat through the handle itself, directory
        // handles through their stored path.
        SftpHandle* sh =
            static_cast<SftpHandle*>(sftp_handle(c.sftp, msg->handle));
        if (sh == nullptr) {
            audit_sftp_op(*c.owner, "fstat", "-", SSH_FX_INVALID_HANDLE);
            sftp_reply_status(msg, SSH_FX_INVALID_HANDLE, "invalid handle");
            break;
        }
        FileEntryInfo info;
        bool ok = false;
        DWORD err = 0;
        if (sh->kind == SftpHandle::kFile) {
            BY_HANDLE_FILE_INFORMATION bi{};
            if (GetFileInformationByHandle(sh->file, &bi)) {
                info = sftp_entry_info_from_win32(
                    bi.dwFileAttributes, bi.nFileSizeHigh, bi.nFileSizeLow,
                    bi.ftLastWriteTime.dwHighDateTime,
                    bi.ftLastWriteTime.dwLowDateTime,
                    bi.ftLastAccessTime.dwHighDateTime,
                    bi.ftLastAccessTime.dwLowDateTime);
                ok = true;
            } else {
                err = GetLastError();
            }
        } else {
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (GetFileAttributesExW(utf8_to_wide(sh->path).c_str(),
                                     GetFileExInfoStandard, &fad)) {
                info = sftp_entry_info_from_win32(
                    fad.dwFileAttributes, fad.nFileSizeHigh, fad.nFileSizeLow,
                    fad.ftLastWriteTime.dwHighDateTime,
                    fad.ftLastWriteTime.dwLowDateTime,
                    fad.ftLastAccessTime.dwHighDateTime,
                    fad.ftLastAccessTime.dwLowDateTime);
                ok = true;
            } else {
                err = GetLastError();
            }
        }
        if (!ok) {
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "fstat", sh->path, fx, err);
            sftp_reply_status(msg, fx, "fstat failed");
            break;
        }
        if (sftp_reply_attributes(msg, info) != 0) {
            audit(*c.owner, "sftp_error", {{"detail", "fstat reply failed"}});
            break;
        }
        audit_sftp_op(*c.owner, "fstat", sh->path, SSH_FX_OK);
        break;
    }
    case SSH_FXP_READDIR: {
        // msg->handle is a public field of struct sftp_client_message_struct
        // (vendored sftp.h:148-164); libssh's parser guarantees it non-NULL
        // for READDIR (buildtree sftpserver.c CLOSE/READDIR case).
        SftpHandle* dh =
            static_cast<SftpHandle*>(sftp_handle(c.sftp, msg->handle));
        if (dh == nullptr || dh->kind != SftpHandle::kDir) {
            // Wrong type counts as invalid — vendor parity: process_read /
            // process_readdir type-check h->type (sftpserver.c:1213-1221).
            audit_sftp_op(*c.owner, "readdir", "-", SSH_FX_INVALID_HANDLE);
            sftp_reply_status(msg, SSH_FX_INVALID_HANDLE, "invalid handle");
            break;
        }
        sftp_readdir_batch(c, msg, dh);
        break;
    }
    case SSH_FXP_EXTENDED: {
        const char* sub = sftp_client_message_get_submessage(msg);
        const std::string subname = sub ? sub : "";
        if (subname == "posix-rename@openssh.com") {
            // Atomic overwrite (Task 8 S8.1, lead ruling): libssh's parser
            // unpacks this extension's two paths — filename=oldpath,
            // data=newpath (sftpserver.c:255-263) — so no manual buffer
            // surgery is needed (unlike readdir@openssh.com below). The
            // server has ADdvertised the extension since Phase 1: the
            // linked sftp_reply_version packs "posix-rename@openssh.com"/1
            // into the VERSION reply (sftpserver.c:845-853, src/CMakeLists
            // .txt:283 puts sftpserver.c in the library) — this case closes
            // that promise instead of answering OP_UNSUPPORTED.
            // MOVEFILE_REPLACE_EXISTING makes the overwrite atomic per the
            // extension contract; a dangling or missing source fails with
            // the underlying error (NO_SUCH_FILE for a missing source).
            const char* raw_old = sftp_client_message_get_filename(msg);
            ssh_string new_s = msg->data;
            const char* raw_new = new_s ? ssh_string_get_char(new_s) : nullptr;
            if (raw_old == nullptr || raw_new == nullptr) {
                audit_sftp_op(*c.owner, "extended:posix-rename@openssh.com",
                              "-", SSH_FX_FAILURE);
                sftp_reply_status(msg, SSH_FX_FAILURE,
                                  "malformed posix-rename request");
                break;
            }
            const ResolvedPath old_rp =
                sftp_resolve_path(raw_old, c.owner->sftp_home);
            const ResolvedPath new_rp =
                sftp_resolve_path(raw_new, c.owner->sftp_home);
            if (!old_rp.ok || !new_rp.ok) {
                // F17: carry the resolver's error into the audit — the reply
                // already has it, and the base RENAME path does too.
                audit_sftp_op(*c.owner, "extended:posix-rename@openssh.com",
                              raw_old, SSH_FX_FAILURE, 0, -1,
                              old_rp.ok ? new_rp.error : old_rp.error);
                sftp_reply_status(msg, SSH_FX_FAILURE,
                                  old_rp.ok ? new_rp.error.c_str()
                                            : old_rp.error.c_str());
                break;
            }
            if (!MoveFileExW(utf8_to_wide(old_rp.path).c_str(),
                             utf8_to_wide(new_rp.path).c_str(),
                             MOVEFILE_REPLACE_EXISTING)) {
                const DWORD err = GetLastError();
                const uint32_t fx = sftp_fx_from_win32_error(err);
                audit_sftp_op(*c.owner, "extended:posix-rename@openssh.com",
                              old_rp.path, fx, err);
                sftp_reply_status(msg, fx, "posix-rename failed");
                break;
            }
            audit_sftp_op(*c.owner, "extended:posix-rename@openssh.com",
                          old_rp.path, SSH_FX_OK);
            sftp_reply_status(msg, SSH_FX_OK, nullptr);
            break;
        }
        if (subname != "readdir@openssh.com") {
            audit_sftp_op(*c.owner, "extended:" + subname, "-",
                          SSH_FX_OP_UNSUPPORTED, 0, -1,
                          "extension not supported");
            sftp_reply_status(msg, SSH_FX_OP_UNSUPPORTED,
                              "extension not supported");
            break;
        }
        // READDIR_EX path. libssh's parser unpacks only the submessage string
        // for extensions it does not special-case (buildtree sftpserver.c:
        // 247-274: hardlink/posix-rename/statvfs/users-groups-by-id get extra
        // unpacking; readdir@openssh.com does not), so msg->handle stays NULL.
        // The intact packet copy lives in msg->complete_message with its read
        // cursor at 0: string #1 = the extension name, string #2 = the
        // directory handle (OpenSSH's readdir@openssh.com request shape).
        // ssh_buffer_get_ssh_string is neither in the installed public headers
        // nor in the shared-library version map, but it is a plain symbol of
        // the static libssh (buildtree src/buffer.c:823) — extern-declared
        // above, same pattern as sftp_reply_version.
        ssh_string sub2 = ssh_buffer_get_ssh_string(msg->complete_message);
        ssh_string handle_s = ssh_buffer_get_ssh_string(msg->complete_message);
        if (handle_s == nullptr) {
            audit_sftp_op(*c.owner, "extended:readdir@openssh.com", "-",
                          SSH_FX_FAILURE, 0, -1,
                          "malformed readdir@openssh.com request");
            sftp_reply_status(msg, SSH_FX_FAILURE,
                              "malformed readdir@openssh.com request");
        } else {
            SftpHandle* dh =
                static_cast<SftpHandle*>(sftp_handle(c.sftp, handle_s));
            if (dh == nullptr || dh->kind != SftpHandle::kDir) {
                audit_sftp_op(*c.owner, "extended:readdir@openssh.com", "-",
                              SSH_FX_INVALID_HANDLE);
                sftp_reply_status(msg, SSH_FX_INVALID_HANDLE, "invalid handle");
            } else {
                sftp_readdir_batch(c, msg, dh);
            }
            ssh_string_free(handle_s);
        }
        if (sub2 != nullptr) ssh_string_free(sub2);
        break;
    }
    case SSH_FXP_STAT:
        sftp_stat_one(c, msg, "stat", /*follow=*/true);
        break;
    case SSH_FXP_LSTAT:
        sftp_stat_one(c, msg, "lstat", /*follow=*/false);
        break;
    case SSH_FXP_CLOSE: {
        // Works for both handle kinds (Task 7): erasing the entry runs the
        // SftpHandle destructor, which FindCloses the enumeration or
        // CloseHandles the file.
        SftpHandle* sh =
            static_cast<SftpHandle*>(sftp_handle(c.sftp, msg->handle));
        if (sh == nullptr) {
            // Vendor parity: process_close answers unknown handles with
            // SSH_FX_INVALID_HANDLE (buildtree sftpserver.c:1315-1318).
            audit_sftp_op(*c.owner, "close", "-", SSH_FX_INVALID_HANDLE);
            sftp_reply_status(msg, SSH_FX_INVALID_HANDLE, "invalid handle");
            break;
        }
        const std::string path = sh->path;  // read before destruction below
        for (auto it = c.sftp_handles.begin();
             it != c.sftp_handles.end(); ++it) {
            if (it->get() == sh) {
                c.sftp_handles.erase(it);  // dtor FindCloses/CloseHandle
                break;
            }
        }
        sftp_handle_remove(c.sftp, sh);  // free the libssh handle-table slot
        audit_sftp_op(*c.owner, "close", path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, "");
        break;
    }
    // ---- Task 8 (S8.1): the name operations ----
    case SSH_FXP_MKDIR: {
        // The requested mode (msg->attr) is accepted and ignored: Windows
        // directories carry ACLs, not POSIX modes (vendor parity — the sample
        // extracts the mode but mkdir() cannot express it either,
        // sftpserver.c:1573-1602). A collision with ANY existing entry —
        // file, directory, or reparse point — maps to
        // SSH_FX_FILE_ALREADY_EXISTS and never touches the occupant
        // (ERROR_FILE_EXISTS/ERROR_ALREADY_EXISTS -> sftp_ops.cpp table).
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
        if (!rp.ok) {
            audit_sftp_op(*c.owner, "mkdir", request, SSH_FX_FAILURE, 0, -1,
                          rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
            break;
        }
        if (!CreateDirectoryW(utf8_to_wide(rp.path).c_str(), nullptr)) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "mkdir", rp.path, fx, err);
            sftp_reply_status(msg, fx, "mkdir failed");
            break;
        }
        audit_sftp_op(*c.owner, "mkdir", rp.path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    case SSH_FXP_RMDIR: {
        // RemoveDirectoryW on a junction or directory-symlink deletes the
        // LINK only — the tree behind it is never traversed or touched
        // (Task 8 S8.2 ruling; verified empirically in the isolated matrix:
        // junction gone, target byte-identical before/after). A non-empty
        // real directory answers ERROR_DIR_NOT_EMPTY -> SSH_FX_FAILURE
        // (libssh 0.11 has no DIR_NOT_EMPTY code — see sftp_ops.cpp table).
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
        if (!rp.ok) {
            audit_sftp_op(*c.owner, "rmdir", request, SSH_FX_FAILURE, 0, -1,
                          rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
            break;
        }
        if (!RemoveDirectoryW(utf8_to_wide(rp.path).c_str())) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "rmdir", rp.path, fx, err);
            sftp_reply_status(msg, fx, "rmdir failed");
            break;
        }
        audit_sftp_op(*c.owner, "rmdir", rp.path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    case SSH_FXP_REMOVE: {
        // Files only, per the op's name (vendor: unlink, sftpserver.c:1889-
        // 1913). A reparse point is removed AS THE LINK: directory-shaped
        // ones via RemoveDirectoryW (deletes the junction/symlink object,
        // never the target — S8.2), file-shaped ones via DeleteFileW (which
        // unlinks the symlink object itself). The entry is probed with
        // FindFirstFileW, which reports the entry's own attributes instead
        // of following the link — a dangling link is still visible and
        // removable, matching POSIX unlink(dangling symlink) == success.
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
        if (!rp.ok) {
            audit_sftp_op(*c.owner, "remove", request, SSH_FX_FAILURE, 0, -1,
                          rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
            break;
        }
        const std::wstring target = utf8_to_wide(rp.path);
        WIN32_FIND_DATAW ffd{};
        const HANDLE probe = FindFirstFileW(target.c_str(), &ffd);
        if (probe == INVALID_HANDLE_VALUE) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "remove", rp.path, fx, err);
            sftp_reply_status(msg, fx, "remove failed");
            break;
        }
        FindClose(probe);
        const bool link_dir =
            (ffd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 &&
            (ffd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        const BOOL ok =
            link_dir ? RemoveDirectoryW(target.c_str())
                     : DeleteFileW(target.c_str());
        if (!ok) {
            // Plain directories land here: DeleteFileW refuses them
            // (empirically ERROR_ACCESS_DENIED -> PERMISSION_DENIED; the
            // POSIX analogue is unlink(dir) -> EPERM/EISDIR -> vendor
            // PERMISSION_DENIED/FAILURE, sftpserver.c:988-1014).
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "remove", rp.path, fx, err);
            sftp_reply_status(msg, fx, "remove failed");
            break;
        }
        audit_sftp_op(*c.owner, "remove", rp.path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    case SSH_FXP_RENAME: {
        // oldpath = msg->filename, newpath = msg->data (parser "sS",
        // sftpserver.c:181-190). Base policy (lead ruling): refuse to
        // overwrite — an existing destination (checked with FindFirstFileW,
        // which sees dangling links too) is SSH_FX_FILE_ALREADY_EXISTS;
        // atomic overwrite lives in posix-rename@openssh.com below. A source
        // that is a reparse point is MOVED AS THE LINK: MoveFileExW renames
        // the directory entry and never the target behind it (S8.2).
        // Destination-existence check + move is not atomic by design; the
        // single-writer test topology makes the race moot, and the atomic
        // variant exists for real concurrent overwrites.
        const char* raw_old = sftp_client_message_get_filename(msg);
        ssh_string new_s = msg->data;
        const char* raw_new = new_s ? ssh_string_get_char(new_s) : nullptr;
        if (raw_old == nullptr || raw_new == nullptr) {
            // Vendor parity for a missing name field (sftpserver.c:1611-1616
            // for rmdir; same shape here).
            audit_sftp_op(*c.owner, "rename", raw_old ? raw_old : "-",
                          SSH_FX_NO_SUCH_FILE);
            sftp_reply_status(msg, SSH_FX_NO_SUCH_FILE, "File name error");
            break;
        }
        const ResolvedPath old_rp =
            sftp_resolve_path(raw_old, c.owner->sftp_home);
        const ResolvedPath new_rp =
            sftp_resolve_path(raw_new, c.owner->sftp_home);
        if (!old_rp.ok || !new_rp.ok) {
            audit_sftp_op(*c.owner, "rename", raw_old, SSH_FX_FAILURE, 0, -1,
                          old_rp.ok ? new_rp.error : old_rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE,
                               old_rp.ok ? new_rp.error.c_str()
                                         : old_rp.error.c_str());
            break;
        }
        WIN32_FIND_DATAW dest{};
        const HANDLE dest_probe =
            FindFirstFileW(utf8_to_wide(new_rp.path).c_str(), &dest);
        if (dest_probe != INVALID_HANDLE_VALUE) {
            FindClose(dest_probe);
            audit_sftp_op(*c.owner, "rename", old_rp.path,
                          SSH_FX_FILE_ALREADY_EXISTS);
            sftp_reply_status(msg, SSH_FX_FILE_ALREADY_EXISTS,
                              "destination exists");
            break;
        }
        if (!MoveFileExW(utf8_to_wide(old_rp.path).c_str(),
                         utf8_to_wide(new_rp.path).c_str(), 0)) {
            const DWORD err = GetLastError();
            const uint32_t fx = sftp_fx_from_win32_error(err);
            audit_sftp_op(*c.owner, "rename", old_rp.path, fx, err);
            sftp_reply_status(msg, fx, "rename failed");
            break;
        }
        audit_sftp_op(*c.owner, "rename", old_rp.path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    case SSH_FXP_SETSTAT: {
        // Lead ruling (S8.1): the ONLY attribute that maps is the write
        // permission — requested mode with any owner/group/other write bit
        // (mask 0222) clears FILE_ATTRIBUTE_READONLY, a mode with no write
        // bits sets it (sftp_mode_wants_readonly). SIZE/truncate, UIDGid/
        // chown, ACMODTIME/utimes and everything else are accepted and
        // ignored with SSH_FX_OK — documented deviation: Windows has no
        // uid/gid model and no meaningful time-write path here. On a reparse
        // point the attribute change lands on the LINK entry, never on
        // whatever is behind it (non-destructive, S8.2-consistent).
        const char* raw = sftp_client_message_get_filename(msg);
        const std::string request = raw ? raw : "";
        const ResolvedPath rp = sftp_resolve_path(request, c.owner->sftp_home);
        if (!rp.ok) {
            audit_sftp_op(*c.owner, "setstat", request, SSH_FX_FAILURE, 0, -1,
                          rp.error);
            sftp_reply_status(msg, SSH_FX_FAILURE, rp.error.c_str());
            break;
        }
        struct sftp_attributes_struct* attr = msg->attr;
        if (attr == nullptr) {
            audit_sftp_op(*c.owner, "setstat", rp.path, SSH_FX_BAD_MESSAGE,
                          0, -1, "malformed setstat");
            sftp_reply_status(msg, SSH_FX_BAD_MESSAGE, "malformed setstat");
            break;
        }
        if ((attr->flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0) {
            const std::wstring target = utf8_to_wide(rp.path);
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (!GetFileAttributesExW(target.c_str(), GetFileExInfoStandard,
                                      &fad)) {
                const DWORD err = GetLastError();
                const uint32_t fx = sftp_fx_from_win32_error(err);
                audit_sftp_op(*c.owner, "setstat", rp.path, fx, err);
                sftp_reply_status(msg, fx, "setstat failed");
                break;
            }
            const uint32_t next =
                sftp_apply_readonly(fad.dwFileAttributes,
                                    sftp_mode_wants_readonly(
                                        attr->permissions));
            if (next != fad.dwFileAttributes &&
                !SetFileAttributesW(target.c_str(), next)) {
                const DWORD err = GetLastError();
                const uint32_t fx = sftp_fx_from_win32_error(err);
                audit_sftp_op(*c.owner, "setstat", rp.path, fx, err);
                sftp_reply_status(msg, fx, "setstat failed");
                break;
            }
        }
        audit_sftp_op(*c.owner, "setstat", rp.path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    case SSH_FXP_FSETSTAT: {
        // Same policy as SETSTAT, addressed through an open handle (file or
        // directory — the handle's stored path is the target). Invalid
        // handles answer SSH_FX_INVALID_HANDLE like the other handle ops.
        SftpHandle* sh =
            static_cast<SftpHandle*>(sftp_handle(c.sftp, msg->handle));
        if (sh == nullptr) {
            audit_sftp_op(*c.owner, "fsetstat", "-",
                          SSH_FX_INVALID_HANDLE);
            sftp_reply_status(msg, SSH_FX_INVALID_HANDLE, "invalid handle");
            break;
        }
        struct sftp_attributes_struct* attr = msg->attr;
        if (attr == nullptr) {
            audit_sftp_op(*c.owner, "fsetstat", sh->path,
                          SSH_FX_BAD_MESSAGE, 0, -1, "malformed fsetstat");
            sftp_reply_status(msg, SSH_FX_BAD_MESSAGE, "malformed fsetstat");
            break;
        }
        if ((attr->flags & SSH_FILEXFER_ATTR_PERMISSIONS) != 0) {
            const std::wstring target = utf8_to_wide(sh->path);
            WIN32_FILE_ATTRIBUTE_DATA fad{};
            if (!GetFileAttributesExW(target.c_str(), GetFileExInfoStandard,
                                      &fad)) {
                const DWORD err = GetLastError();
                const uint32_t fx = sftp_fx_from_win32_error(err);
                audit_sftp_op(*c.owner, "fsetstat", sh->path, fx, err);
                sftp_reply_status(msg, fx, "fsetstat failed");
                break;
            }
            const uint32_t next =
                sftp_apply_readonly(fad.dwFileAttributes,
                                    sftp_mode_wants_readonly(
                                        attr->permissions));
            if (next != fad.dwFileAttributes &&
                !SetFileAttributesW(target.c_str(), next)) {
                const DWORD err = GetLastError();
                const uint32_t fx = sftp_fx_from_win32_error(err);
                audit_sftp_op(*c.owner, "fsetstat", sh->path, fx, err);
                sftp_reply_status(msg, fx, "fsetstat failed");
                break;
            }
        }
        audit_sftp_op(*c.owner, "fsetstat", sh->path, SSH_FX_OK);
        sftp_reply_status(msg, SSH_FX_OK, nullptr);
        break;
    }
    default: {
        const uint8_t op = sftp_client_message_get_type(msg);
        audit_sftp_op(*c.owner, "op" + std::to_string(op), "-",
                      SSH_FX_OP_UNSUPPORTED, 0, -1,
                      "ps-sshd: operation not implemented");
        sftp_reply_status(msg, SSH_FX_OP_UNSUPPORTED,
                          "ps-sshd: operation not implemented");
        break;
    }
    }
}

// Drains the complete SFTP packets cb_sftp_data counted. Runs on the event
// thread between dopoll passes. The counter gate is load-bearing: every
// sftp_get_client_message ends in a BLOCKING ssh_channel_read
// (sftp_common.c:79), so it must only run when the scan proved a full packet
// is buffered — an ungated drain would park the event thread on the first
// empty probe (the Task 7 S7.4 coexist stall). NULL despite the gate means an
// error state: audit it, reset, and let the next callback re-arm.
static void pump_sftp(Chan& c, ssh_session session) {
    if (!c.sftp_active || c.closed.load()) return;
    while (c.sftp_pending > 0) {
        // Mark this message in-hand for the whole iteration: the blocking
        // read inside sftp_get_client_message can run packet callbacks that
        // re-enter cb_sftp_data, and that recount must not lose the message
        // we are about to decrement (see sftp_inflight docs on Chan).
        c.sftp_inflight = 1;
        sftp_client_message msg = sftp_get_client_message(c.sftp);
        // Defensive re-check (carryover triage item 1; TRIGGER UNCONFIRMED —
        // see docs/AUDIT-STATE.md): the blocking read inside
        // sftp_get_client_message runs packet callbacks (documented for
        // cb_sftp_data at the Chan::sftp_inflight comment, "observed live");
        // IF a CHANNEL_CLOSE/EOF callback can re-enter here, cb_channel_close
        // runs reap_chan, which frees c.sftp and zeroes the counters. Without
        // this check the loop would then decrement a zeroed sftp_pending
        // (size_t underflow) and call sftp_get_client_message(nullptr).
        // Stopping when the channel is closed or the sftp session is gone is
        // unconditionally correct, confirmed trigger or not.
        if (c.closed.load() || !c.sftp) break;
        if (!msg) {
            const char* err = ssh_get_error(session);
            audit(*c.owner, "sftp_read_error",
                  {{"detail", err ? err : "unknown"}});
            c.sftp_pending = 0;
            c.sftp_inflight = 0;
            break;
        }
        sftp_dispatch(c, msg);
        sftp_client_message_free(msg);
        --c.sftp_pending;
        c.sftp_inflight = 0;
    }
}

// ---- channel open -----------------------------------------------------------
static ssh_channel cb_channel_open(ssh_session session, void* userdata) {
    Conn* conn = static_cast<Conn*>(userdata);
    ssh_channel channel = ssh_channel_new(session);
    if (!channel) return nullptr;
    auto c = std::make_shared<Chan>();
    c->owner = conn;
    c->ch = channel;
    ssh_callbacks_init(&c->cb);
    c->cb.userdata = c.get();
    c->cb.channel_pty_request_function = cb_pty_request;
    c->cb.channel_shell_request_function = cb_shell_request;
    c->cb.channel_exec_request_function = cb_exec_request;
    c->cb.channel_subsystem_request_function = cb_subsystem_request;
    c->cb.channel_data_function = cb_sftp_data;
    c->cb.channel_eof_function = cb_channel_eof;
    c->cb.channel_close_function = cb_channel_close;
    ssh_set_channel_callbacks(channel, &c->cb);
    conn->chans.push_back(c);
    return channel;
}

// ---- connection thread -------------------------------------------------------
static void flush_chan(Chan& c) {
    if (c.closed.load() || !c.ch) return;
    std::deque<std::string> out, err;
    {
        std::lock_guard<std::mutex> guard(c.q_mutex);
        out.swap(c.q_stdout);
        err.swap(c.q_stderr);
    }
    for (const std::string& chunk : out) {
        if (!chunk.empty()) ssh_channel_write(c.ch, chunk.data(), chunk.size());
    }
    for (const std::string& chunk : err) {
        if (!chunk.empty()) ssh_channel_write_stderr(c.ch, chunk.data(), chunk.size());
    }
}

static void pump_shell_stdin(Chan& c) {
    if (!c.shell_mode || c.closed.load() || !c.ch) return;
    std::shared_ptr<PowerShellShell> shell;
    {
        std::lock_guard<std::mutex> guard(c.shell_mutex);
        shell = c.shell;
    }
    if (!shell) return;
    char buf[4096];
    int n = ssh_channel_read_timeout(c.ch, buf, sizeof(buf), 0, 0);
    if (n <= 0) return;
    // commands arrive line-wise; buffer partial lines so a sentinel can be
    // rewritten whole
    c.stdin_acc.append(buf, static_cast<size_t>(n));
    size_t nl;
    while ((nl = c.stdin_acc.find('\n')) != std::string::npos) {
        std::string line = c.stdin_acc.substr(0, nl);
        c.stdin_acc.erase(0, nl + 1);
        if (!line.empty() && line.back() == '\r') line.pop_back();
        shell->write(translate_shell_line(line));
    }
}

static void handle_connection(ssh_session session, std::shared_ptr<Conn> conn) {
    struct ssh_server_callbacks_struct scb{};
    ssh_callbacks_init(&scb);
    scb.userdata = conn.get();
    scb.auth_none_function = cb_auth_none;
    scb.auth_password_function = cb_auth_password;
    scb.auth_pubkey_function = cb_auth_pubkey;
    scb.channel_open_request_session_function = cb_channel_open;
    ssh_set_server_callbacks(session, &scb);

    // Diagnostic verbosity for this session (gated by PS_SSHD_SSH_LOG in
    // cmd_serve): libssh's packet/channel tracing consults the SESSION
    // verbosity, not the global one set with ssh_set_log_level.
    if (const char* loglvl = getenv("PS_SSHD_SSH_LOG")) {
        const int verbosity = atoi(loglvl);
        ssh_options_set(session, SSH_OPTIONS_LOG_VERBOSITY, &verbosity);
    }

    if (ssh_handle_key_exchange(session) != SSH_OK) {
        // S5 (audit cycle 1, F6): pre-auth failure, audited best-effort.
        // Limits, documented: libssh exposes no client identity before
        // authentication completes — no username, no offered key — and this
        // build does not capture the peer address at accept(), so the event
        // carries only the stage and libssh's error string. Banner-phase
        // drops and key-exchange mismatches both surface here.
        const char* err = ssh_get_error(session);
        audit(*conn, "conn_preauth_failed", {{"stage", "kex"}, {"detail", err ? err : "unknown"}});
        ssh_disconnect(session);
        return;
    }
    audit(*conn, "connection_established", {});

    ssh_event event = ssh_event_new();
    ssh_event_add_session(event, session);

    auto reap_all = [&]() {
        for (auto& c : conn->chans) reap_chan(c.get());
    };

    bool finished = false;
    while (!finished) {
        // SSH_AGAIN (-2) just means "nothing arrived within the timeout";
        // only SSH_ERROR means the connection is gone.
        int rc = ssh_event_dopoll(event, 100);
        if (rc == SSH_ERROR) {
            // Diagnosis aid (Task 7): libssh's error string distinguishes a
            // real peer disconnect from an internal fatal (e.g. "Window
            // exceeded", channels.c:678) that silently kills the loop.
            const char* err = ssh_get_error(session);
            if (!conn->authed) {
                // S5: never completed authentication — an early disconnect /
                // banner-phase drop is a pre-auth failure, not a session end.
                // Same best-effort identity limits as the kex path above.
                audit(*conn, "conn_preauth_failed",
                      {{"stage", "early_disconnect"}, {"detail", err ? err : "unknown"}});
            } else {
                audit(*conn, "conn_closed_client", {{"detail", err ? err : "unknown"}});
            }
            reap_all();
            break; // socket gone or fatal error
        }

        bool any_active = false;
        // Snapshot before iterating: cb_channel_open push_backs onto
        // conn->chans and can run RE-ENTRANTLY from the blocking
        // ssh_channel_read inside pump_sftp/pump_shell_stdin (a CHANNEL
        // OPEN packet arriving while another channel is being drained).
        // A push_back reallocation would free the storage the running
        // range-for walks — Task 7 crash 0xC0000005 (read of 0xFFFF...FFFF
        // at c.closed.load(), symbolised via build-zi PDB). Iterate an
        // owned copy; newly opened channels are picked up next pass.
        auto chans_snapshot = conn->chans;
        for (auto& csp : chans_snapshot) {
            Chan& c = *csp;
            if (!c.closed.load()) any_active = true;
            pump_shell_stdin(c);
            pump_sftp(c, session);
            flush_chan(c);
            if (c.work_done.load() && !c.exit_sent && !c.closed.load()) {
                // deliver exit status, then close the channel ourselves
                c.exit_sent = true;
                int code = c.exit_code.load();
                ssh_channel_request_send_exit_status(c.ch, code);
                ssh_channel_send_eof(c.ch);
                ssh_channel_close(c.ch);
                audit(*conn, "session_finished",
                      {{"exit_code", std::to_string(code)},
                       {"shell", c.shell_mode ? "true" : "false"},
                       {"timed_out", c.timed_out ? "true" : "false"}});
            }
        }
        // Idle reclaim: with no open channel the connection would otherwise
        // die the moment its last channel closed, killing multiplexed clients
        // (ssh2-style pools open channels over the life of one connection).
        // Hold it for idle_grace_ms instead; any open channel revives it.
        if (!any_active) {
            long long now = static_cast<long long>(GetTickCount64());
            if (conn->idle_since_ms < 0) {
                conn->idle_since_ms = now;
            } else if (now - conn->idle_since_ms >= conn->idle_grace_ms) {
                audit(*conn, "conn_closed_idle",
                      {{"idle_ms", std::to_string(now - conn->idle_since_ms)}});
                finished = true;
            }
        } else {
            conn->idle_since_ms = -1;
        }
    }

    ssh_event_remove_session(event, session);
    // Queued channel packets (data, exit status, EOF, close) are only put on
    // the wire by the event loop; drain a few rounds before tearing down or
    // the client sees a bare disconnect.
    for (int i = 0; i < 20; ++i) {
        if (ssh_event_dopoll(event, 50) == SSH_ERROR) break;
    }
    for (auto& c : conn->chans) {
        if (c->worker.joinable()) c->worker.join();
        if (c->ch) {
            ssh_channel_free(c->ch);
            c->ch = nullptr;
        }
    }
    ssh_disconnect(session);
    // Keep polling briefly so the peer's DISCONNECT lands on an open socket;
    // closing immediately makes the client's own DISCONNECT hit a reset and
    // OpenSSH reports "Connection aborted" (and a non-zero exit).
    for (int i = 0; i < 10 && ssh_is_connected(session); ++i) {
        if (ssh_event_dopoll(event, 50) == SSH_ERROR) break;
    }
    ssh_event_free(event);
    ssh_free(session);
}

} // namespace

int cmd_serve(const Config& cfg) {
#ifdef _WIN32
    // Task 7 diagnostics: symbolized crash dumps to stderr when asked.
    if (getenv("PS_SSHD_CRASHDUMP") != nullptr) {
        SetUnhandledExceptionFilter(ps_sshd_crash_filter);
        SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX |
                     SEM_NOOPENFILEERRORBOX);
    }
#endif
    Config resolved = cfg;
    if (!resolve_config(resolved)) {
        std::fprintf(stderr, "ps-sshd serve: %s\n", resolved.error.c_str());
        report_startup_failure(resolved.error);
        return 1;
    }
    // Tie our lifetime to every child powershell: children inherit job
    // membership, and KILL_ON_JOB_CLOSE means that however ps-sshd dies
    // (service stop, crash, uninstall), no child survives as an orphan that
    // could hold inherited sockets open after we are gone.
    {
        HANDLE job = CreateJobObjectW(nullptr, nullptr);
        if (job) {
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION info{};
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &info,
                                         sizeof(info))) {
                // Carryover triage: previously SILENT on this branch (the old
                // && chain skipped the warning), which degraded to "children
                // may survive us" with no signal at all.
                const DWORD err = GetLastError();
                std::fprintf(stderr,
                             "ps-sshd serve: warning: SetInformationJobObject failed "
                             "(%lu); child powershell processes may outlive us\n",
                             err);
                report_startup_failure("SetInformationJobObject failed (" +
                                       std::to_string(err) +
                                       "); child powershell processes may outlive us");
            } else if (!AssignProcessToJobObject(job, GetCurrentProcess())) {
                const DWORD err = GetLastError();
                std::fprintf(stderr,
                             "ps-sshd serve: warning: job assignment failed (%lu); "
                             "child powershell processes may outlive us\n",
                             err);
                report_startup_failure("job assignment failed (" + std::to_string(err) +
                                       "); child powershell processes may outlive us");
            }
            // job handle intentionally never closed: it dies with us
        } else {
            // Also previously silent.
            const DWORD err = GetLastError();
            std::fprintf(stderr,
                         "ps-sshd serve: warning: CreateJobObjectW failed (%lu); "
                         "child powershell processes may outlive us\n",
                         err);
            report_startup_failure("CreateJobObjectW failed (" + std::to_string(err) +
                                   "); child powershell processes may outlive us");
        }
    }
    std::string host_key = join_path(resolved.state_dir, "host_ed25519.pem");
    std::string pem;
    KeyPairPem key;
    std::string err;
    if (!read_file(host_key, pem) || !load_ed25519_pem(pem, key, err)) {
        std::fprintf(stderr,
                     "ps-sshd serve: host key missing or unreadable at %s (%s). "
                     "Run 'ps-sshd install' first; refusing to auto-regenerate.\n",
                     host_key.c_str(), err.c_str());
        report_startup_failure("host key missing or unreadable at " + host_key + " (" + err + ")");
        return 1;
    }

    ssh_threads_set_callbacks(ssh_threads_get_default());
    if (ssh_init() != SSH_OK) {
        std::fprintf(stderr, "ps-sshd serve: ssh_init failed\n");
        report_startup_failure("ssh_init failed");
        return 1;
    }

    // Diagnostics hook: PS_SSHD_SSH_LOG=<level> raises libssh logging to
    // stderr (1 warning, 2 protocol, 3 packets, 4 functions). Off by default.
    if (const char* loglvl = getenv("PS_SSHD_SSH_LOG")) {
        ssh_set_log_level(atoi(loglvl));
    }

    // Idle-reclaim grace in ms; PS_SSHD_IDLE_GRACE_MS makes reclaim provable
    // in seconds. Invalid or negative values fall back to the 60 s default.
    long long idle_grace_ms = 60000;
    if (const char* v = getenv("PS_SSHD_IDLE_GRACE_MS")) {
        char* end = nullptr;
        long long parsed = strtoll(v, &end, 10);
        if (end && end != v && *end == '\0' && parsed >= 0) {
            idle_grace_ms = parsed;
        } else {
            std::fprintf(stderr,
                         "ps-sshd serve: ignoring invalid PS_SSHD_IDLE_GRACE_MS='%s'\n",
                         v);
            report_startup_failure(std::string("ignoring invalid PS_SSHD_IDLE_GRACE_MS='") + v +
                                   "'");
        }
    }

    ssh_bind bind = ssh_bind_new();
    if (!bind) {
        std::fprintf(stderr, "ps-sshd serve: ssh_bind_new failed\n");
        report_startup_failure("ssh_bind_new failed");
        return 1;
    }
    std::string port_str = std::to_string(resolved.port);
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_HOSTKEY, host_key.c_str());
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDADDR, resolved.bind.c_str());
    ssh_bind_options_set(bind, SSH_BIND_OPTIONS_BINDPORT_STR, port_str.c_str());
    if (ssh_bind_listen(bind) < 0) {
        const char* bind_err = ssh_get_error(bind);
        std::fprintf(stderr, "ps-sshd serve: cannot listen on %s:%d (%s)\n",
                     resolved.bind.c_str(), resolved.port, bind_err ? bind_err : "");
        report_startup_failure("cannot listen on " + resolved.bind + ":" +
                               std::to_string(resolved.port) + " (" +
                               (bind_err ? bind_err : "unknown") + ")");
        ssh_bind_free(bind);
        ssh_finalize();
        return 1;
    }
    std::printf("ps-sshd listening on %s:%d (state %s)\n", resolved.bind.c_str(), resolved.port,
                resolved.state_dir.c_str());
    std::fflush(stdout);

    std::string audit_path = join_path(resolved.state_dir, "audit.log");
    std::string authz_path = join_path(resolved.state_dir, "authorized_keys");
    long long timeout_ms = resolved.exec_timeout_ms;

    // Manual accept (instead of ssh_bind_accept) so each accepted socket can
    // be hardened before libssh adopts it. Task 7 diagnosis: without
    // TCP_NODELAY the server's small outbound packets (SFTP status replies,
    // window adjusts) can be held by TCP's small-packet rule while the peer
    // waits on them — observed as transfers stalling with the final packets
    // missing until unrelated inbound traffic unblocked the connection.
    // OpenSSH sets TCP_NODELAY on connections; libssh only does so for
    // outgoing (client) sockets (connect.c:150), never for accepted ones.
    // S4 (audit cycle 1, F5): a failing accept must never tight-spin. Back
    // off briefly and audit at most one accept_error per 5 s, so a persistent
    // failure (descriptor exhaustion, for example) is visible without flooding
    // audit.log at line rate. Single-threaded accept loop; the static state is
    // safe by construction.
    auto accept_failure = [&](const std::string& detail) {
        Sleep(100);
        static ULONGLONG last_accept_err_ms = 0;
        const ULONGLONG now_ms = GetTickCount64();
        if (last_accept_err_ms == 0 || now_ms - last_accept_err_ms >= 5000) {
            last_accept_err_ms = now_ms;
            audit_append(audit_path, "accept_error", {{"detail", detail}, {"backoff_ms", "100"}});
        }
    };

    const socket_t listen_fd = ssh_bind_get_fd(bind);
    for (;;) {
        ssh_session session = ssh_new();
        if (!session) {
            // F8-4: a bare break fell through to `return 0`, reporting a loop
            // that could not allocate a single session as a clean exit. Say so
            // and exit non-zero so the task manager sees the failure.
            std::fprintf(stderr, "[ps-sshd] ssh_new() failed (out of memory?); exiting\n");
            std::fflush(stderr);
            report_startup_failure("ssh_new() failed (out of memory?); exiting");
            ssh_bind_free(bind);
            ssh_finalize();
            return 1;
        }
        auto conn = std::make_shared<Conn>();
        conn->audit_path = audit_path;
        conn->authz_path = authz_path;
        conn->exec_timeout_ms = timeout_ms;
        conn->idle_grace_ms = idle_grace_ms;
        conn->sftp_home = parent_dir_of(authz_path);
        socket_t fd = accept(listen_fd, nullptr, nullptr);
        if (fd == INVALID_SOCKET) {
            ssh_free(session);
            char detail[64];
            std::snprintf(detail, sizeof(detail), "accept failed: WSAGetLastError=%lu",
                          static_cast<unsigned long>(WSAGetLastError()));
            accept_failure(detail);
            continue;
        }
        BOOL nodelay = TRUE;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY,
                   reinterpret_cast<const char*>(&nodelay), sizeof(nodelay));
        if (ssh_bind_accept_fd(bind, session, fd) != SSH_OK) {
            closesocket(fd);
            ssh_free(session);
            accept_failure("ssh_bind_accept_fd failed");
            continue;
        }
        std::thread(handle_connection, session, conn).detach();
    }
    ssh_bind_free(bind);
    ssh_finalize();
    return 0;
}

} // namespace psshd