// ps-sshd: Windows SSH endpoint that hands sessions to PowerShell.
// Modes are deliberate (see DESIGN.md): install/uninstall/upgrade mutate the machine,
// serve is what Task Scheduler runs, the rest are operator helpers.
#include "config.h"
#include "install.h"
#include "server.h"

#include <cstdio>
#include <string>

namespace {

void print_help() {
    std::printf(
        "ps-sshd - SSH endpoint for PowerShell, runs as SYSTEM under Task Scheduler\n"
        "\n"
        "usage: ps-sshd <mode> [flags]\n"
        "\n"
        "modes:\n"
        "  install        self-elevate, copy to Program Files,\n"
        "                 generate host + client ed25519 keys, authorize the client\n"
        "                 key in the user's .ssh, register the SYSTEM task, verify,\n"
        "                 then show a dialog with the key and open actions\n"
        "  uninstall      stop + delete the scheduled task (add --purge to also\n"
        "                 delete state and program files)\n"
        "  upgrade        binary-only service update: stop the task, swap the exe\n"
        "                 in the program dir, restart; never touches keys,\n"
        "                 authorized_keys, firewall, or the task definition\n"
        "  serve          run the SSH server in this process (what the task runs)\n"
        "  keygen         generate a client ed25519 keypair into %USERPROFILE%\\.ssh\n"
        "  keygc          scan .ssh for <host>-<date>-secret[_N] keypairs; dry-run\n"
        "                 lists KEEP/DELETE verdicts (KEEP = blob still in the state\n"
        "                 authorized_keys); --apply deletes orphans and prunes stale\n"
        "                 ps-sshd@ lines from user+state authorized_keys (.bak first)\n"
        "  status         task registered? port listening? keys present?\n"
        "  fingerprint    print the host key fingerprint\n"
        "\n"
        "flags:\n"
        "  --port N            listen port (default 2222)\n"
        "  --bind ADDR         bind address (default 0.0.0.0)\n"
        "  --state-dir DIR     state dir (default %%ProgramData%%\\ps-sshd; --state accepted)\n"
        "  --task-name NAME    scheduled task + firewall rule name (default ps-sshd)\n"
        "  --ssh-dir DIR       client-key dir for keygen/install (default %%USERPROFILE%%\\.ssh)\n"
        "  --program-dir DIR   install/uninstall program dir (default %%ProgramFiles%%\\ps-sshd)\n"
        "  --timeout-ms N      exec timeout (default 120000)\n"
        "  --key-name NAME     client key base name (default ps-sshd_ed25519)\n"
        "  --purge             uninstall: also remove state/program files\n"
        "  --replace-key       install/keygen: overwrite an existing keypair\n"
        "  --apply             keygc: execute deletions (default is dry-run)\n");
}

} // namespace

int main(int argc, char** argv) {
    psshd::Config cfg = psshd::parse_config(argc, argv);
    if (!cfg.error.empty()) {
        std::fprintf(stderr, "ps-sshd: %s\n", cfg.error.c_str());
        return 2;
    }
    for (const std::string& w : cfg.warnings) std::fprintf(stderr, "ps-sshd: %s\n", w.c_str());
    if (cfg.mode.empty() || cfg.mode == "help") {
        print_help();
        return cfg.mode.empty() ? 2 : 0;
    }
    if (!psshd::resolve_config(cfg) && cfg.mode != "keygen") {
        std::fprintf(stderr, "ps-sshd: %s\n", cfg.error.c_str());
        return 1;
    }
    if (cfg.mode == "install") return psshd::cmd_install(cfg, argc, argv);
    if (cfg.mode == "uninstall") return psshd::cmd_uninstall(cfg, argc, argv);
    if (cfg.mode == "upgrade") return psshd::cmd_upgrade(cfg, argc, argv);
    if (cfg.mode == "serve") return psshd::cmd_serve(cfg);
    if (cfg.mode == "keygen") return psshd::cmd_keygen(cfg);
    if (cfg.mode == "keygc") return psshd::cmd_keygc(cfg);
    if (cfg.mode == "status") return psshd::cmd_status(cfg);
    if (cfg.mode == "fingerprint") return psshd::cmd_fingerprint(cfg);
    std::fprintf(stderr, "ps-sshd: unreachable mode branch\n");
    return 2;
}