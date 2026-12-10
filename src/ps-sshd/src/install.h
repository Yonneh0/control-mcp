// Operator-facing modes: install / uninstall / upgrade / keygen / keygc / status / fingerprint.
// All of these touch machine state (tasks, ACLs, dialogs) and say exactly what
// happened - success alone is never implied by a zero exit code.
#pragma once

#include "config.h"

namespace psshd {

int cmd_install(const Config& cfg, int argc, char** argv);
int cmd_uninstall(const Config& cfg, int argc, char** argv);
int cmd_upgrade(const Config& cfg, int argc, char** argv);
int cmd_keygen(const Config& cfg);
int cmd_keygc(const Config& cfg);
int cmd_status(const Config& cfg);
int cmd_fingerprint(const Config& cfg);

} // namespace psshd