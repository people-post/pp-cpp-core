#pragma once

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * A host process's own metrics, for its status server's /metrics: `pp_build_info` {version, commit, tag} (always 1)
 * and `pp_process_start_time_seconds` (Unix seconds), set now; at each scrape `pp_process_uptime_seconds`, and where
 * the OS says (OsProcessStats) `pp_process_cpu_seconds`, `pp_process_resident_memory_bytes`, `pp_process_threads` and
 * `pp_process_open_fds`. The build's identity is this build's (AppVersion, BuildInfo). Hold the returned collector for
 * as long as the process serves its metrics.
 */
ScopedMetricsCollector RegisterProcessMetrics(MetricsRegistry& registry = MetricsRegistry::Global());

} // namespace pp::core
