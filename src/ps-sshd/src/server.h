#pragma once

#include "config.h"

namespace psshd {

// Runs the SSH server in this process until the socket dies or the process is
// terminated. This is the mode Task Scheduler executes.
int cmd_serve(const Config& cfg);

} // namespace psshd