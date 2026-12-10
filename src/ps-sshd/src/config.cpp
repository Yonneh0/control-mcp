#include "config.h"
#include "util.h"

#include <cstdlib>

namespace psshd {

static bool need_value(int argc, char** argv, int i, const char* flag, std::string& out) {
    if (i + 1 >= argc) {
        out = std::string("missing value for ") + flag;
        return false;
    }
    out = argv[i + 1];
    return true;
}

Config parse_config(int argc, char** argv) {
    Config cfg;
    if (argc >= 2) {
        std::string first = argv[1];
        const std::string modes = "install uninstall upgrade serve keygen keygc status fingerprint";
        bool known = false;
        size_t pos = 0;
        while (pos < modes.size()) {
            size_t next = modes.find(' ', pos);
            std::string m = modes.substr(pos, next == std::string::npos ? std::string::npos : next - pos);
            if (m == first) known = true;
            if (next == std::string::npos) break;
            pos = next + 1;
        }
        if (!known) {
            cfg.error = "unknown mode '" + first + "'; expected one of: install, uninstall, upgrade, serve, keygen, keygc, status, fingerprint";
            return cfg;
        }
        cfg.mode = first;
    }
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        std::string v;
        if (a == "--port") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            // S10 (audit cycle 1, F14): strict digits-only parse. atoi() once
            // accepted "22abc", " 22", "+22" — silent coercion of operator
            // typos into a listening port.
            unsigned long long p = 0;
            if (!parse_uint_strict(v, p) || p < 1 || p > 65535) {
                cfg.error = "--port must be an integer 1..65535 (digits only)";
                return cfg;
            }
            cfg.port = static_cast<int>(p);
            ++i;
        } else if (a == "--bind") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            cfg.bind = v;
            ++i;
        } else if (a == "--state-dir" || a == "--state") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            // S8 (audit cycle 1, F9): a relative state dir resolves against
            // whatever working directory the service happens to have — the
            // state (host key, trust set, audit log) would silently move.
            // Empty stays "unset" (resolve_config applies the default).
            if (!v.empty() && !is_absolute_path(v)) {
                cfg.error = "--state-dir must be an absolute path (e.g. C:\\ProgramData\\ps-sshd or "
                            "\\\\server\\share\\ps-sshd); relative paths are refused";
                return cfg;
            }
            cfg.state_dir = v;
            ++i;
        } else if (a == "--task-name") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            if (v.empty()) { cfg.error = "--task-name must not be empty"; return cfg; }
            cfg.task_name = v;
            ++i;
        } else if (a == "--ssh-dir") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            // Same rule as --state-dir (S8/F9): a relative override resolves
            // against whatever cwd the process happens to have (an elevated
            // install runs from system32), silently placing the key pair /
            // authorized_keys somewhere unintended. Refused, not coerced.
            if (!is_absolute_path(v)) {
                cfg.error = "--ssh-dir must be an absolute path; relative paths are "
                            "refused (same rule as --state-dir)";
                return cfg;
            }
            cfg.ssh_dir_override = v;
            ++i;
        } else if (a == "--program-dir") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            // Same rule as --state-dir, with a sharper edge: the task XML's
            // <Exec><Command> receives this path and Task Scheduler resolves a
            // relative path against ITS OWN working directory, so a relative
            // override would point the scheduled task at a different exe than
            // the one just installed — silent version skew.
            if (!is_absolute_path(v)) {
                cfg.error = "--program-dir must be an absolute path; relative paths are "
                            "refused (same rule as --state-dir)";
                return cfg;
            }
            cfg.program_dir_override = v;
            ++i;
        } else if (a == "--timeout-ms") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            // S10: strict digits-only parse + bounded range (floor 1 s keeps
            // the old guard; ceiling 24 h stops a typo'd 13-digit value from
            // pinning exec workers forever).
            unsigned long long t = 0;
            if (!parse_uint_strict(v, t) || t < 1000 || t > 86400000ULL) {
                cfg.error = "--timeout-ms must be an integer 1000..86400000 (digits only)";
                return cfg;
            }
            cfg.exec_timeout_ms = static_cast<long long>(t);
            ++i;
        } else if (a == "--key-name") {
            if (!need_value(argc, argv, i, a.c_str(), v)) { cfg.error = v; return cfg; }
            cfg.key_name = v;
            ++i;
        } else if (a == "--purge") {
            cfg.purge = true;
        } else if (a == "--replace-key") {
            cfg.replace_key = true;
        } else if (a == "--host") {
            cfg.host_key = true;
        } else if (a == "--apply") {
            cfg.apply = true;
        } else if (a == "--help" || a == "-h") {
            cfg.mode = "help";
        } else {
            cfg.warnings.push_back("ignoring unrecognized argument: " + a);
        }
    }
    return cfg;
}

bool resolve_config(Config& cfg) {
    if (cfg.state_dir.empty()) cfg.state_dir = join_path(program_data_dir(), "ps-sshd");
    if (!ensure_dir(cfg.state_dir)) {
        cfg.error = "cannot create state directory: " + cfg.state_dir;
        return false;
    }
    return true;
}

} // namespace psshd