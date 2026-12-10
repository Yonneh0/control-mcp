// Command-line surface: mode + flags. Deliberately tiny - state lives in files,
// not in a config language.
#pragma once

#include <string>
#include <vector>

namespace psshd {

struct Config {
    std::string mode; // install | uninstall | upgrade | serve | keygen | keygc | status | fingerprint
    int port = 2222;
    std::string bind = "0.0.0.0";
    std::string state_dir; // empty => %ProgramData%\ps-sshd, filled by resolve()
    std::string task_name = "ps-sshd"; // scheduled task + firewall rule name
    std::string ssh_dir_override; // keygen/install: client-key dir (default %USERPROFILE%\.ssh)
    std::string program_dir_override; // install/uninstall: program dir (default %ProgramFiles%\ps-sshd)
    long long exec_timeout_ms = 120000;
    std::string key_name = "ps-sshd_ed25519"; // client keypair base name under .ssh
    bool purge = false;   // uninstall: also remove state dir
    bool replace_key = false; // install/keygen: overwrite an existing keypair
    bool host_key = false; // keygen: write the host key into the state dir
    bool apply = false;   // keygc: execute deletions (default is dry-run)
    std::string error;   // non-empty => parse failed, message for the user
    std::vector<std::string> warnings;
};

Config parse_config(int argc, char** argv);
// Fills state_dir when empty and normalizes paths; returns false with error set.
bool resolve_config(Config& cfg);

} // namespace psshd