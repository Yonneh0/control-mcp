// One JSON object per line: {ts, event, ...fields}. Append-only, best effort -
// an append failure is reported once per process on stderr (and returned in
// the bool) but never crashes the session.
#pragma once

#include <string>
#include <vector>
#include <utility>

namespace psshd {

using AuditFields = std::vector<std::pair<std::string, std::string>>;

bool audit_append(const std::string& path, const std::string& event, const AuditFields& fields);

// Headless visibility for serve-startup failures: writes ONE Windows
// Application event log entry (source "ps-sshd", event ID 100, ERROR level)
// so a failure that only reaches stderr is still observable under the
// deployed Task Scheduler configuration (no console, no debugger). Best
// effort: no-op when event-log source registration fails. Not expected to
// throw — but that is intent, not a measured property: the code is
// UNCOMPILED, and what an unregistered source / unregistered message file
// do on a clean machine is a first-real-build question (see the ps-sshd
// README's "First real build must exercise" list).
// The message should be complete (where relevant, include the last error
// captured at report time, labelled as such — 0 may mean "nothing was
// captured", not "no error occurred"); the process prefix and event
// metadata are added here.
void report_startup_failure(const std::string& message);

// Exposed for tests: builds the JSON line without touching the filesystem.
std::string audit_format_line(const std::string& ts_iso, const std::string& event, const AuditFields& fields);

// Cycle-2 F-T12-2 (lead ruling): exec-output truncation is audited as ONE LINE
// PER TRUNCATED STREAM — never a merged "stdout+stderr" line; machine-readable
// precision beats compactness. Pure function (no filesystem, no clock), so the
// single/dual emission logic is unit-testable without a server. Each returned
// AuditFields set carries that stream's own stream name, dropped_bytes and
// cap_bytes; an empty result means neither stream truncated.
std::vector<AuditFields> exec_truncation_audit_lines(bool stdout_truncated, unsigned long long stdout_dropped,
                                                     bool stderr_truncated, unsigned long long stderr_dropped,
                                                     unsigned long long cap_bytes);

} // namespace psshd