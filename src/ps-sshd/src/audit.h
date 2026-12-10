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