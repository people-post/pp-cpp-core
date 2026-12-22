#include "core/product/status/ProcessMetrics.h"

#include "core/product/AppVersion.h"
#include "core/product/BuildInfo.h"
#include "core/product/os/OsProcessStats.h"

#include <chrono>

namespace pp::core {
namespace {

double UnixSeconds(const std::chrono::system_clock::time_point at) {
  return std::chrono::duration<double>(at.time_since_epoch()).count();
}

void CollectProcess(MetricsRegistry& r, const std::chrono::steady_clock::time_point started) {
  r.Gauge("pp_process_uptime_seconds", "Seconds since this process started.")
      .Set(std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count());
  const OsProcessStats stats = ReadOsProcessStats();
  if (!stats.available) {
    return;
  }
  r.Gauge("pp_process_cpu_seconds", "User + system CPU seconds used (monotonic; use rate()).").Set(stats.cpu_seconds);
  r.Gauge("pp_process_resident_memory_bytes", "Resident memory.").Set(static_cast<double>(stats.resident_bytes));
  r.Gauge("pp_process_threads", "OS threads.").Set(static_cast<double>(stats.threads));
  r.Gauge("pp_process_open_fds", "Open file descriptors.").Set(static_cast<double>(stats.open_fds));
}

} // namespace

ScopedMetricsCollector RegisterProcessMetrics(MetricsRegistry& registry) {
  registry
      .Gauge("pp_build_info", "This build (value is always 1).",
             {{"version", AppVersionString()}, {"commit", BuildCommit()}, {"tag", BuildTag()}})
      .Set(1);
  registry.Gauge("pp_process_start_time_seconds", "Process start, Unix seconds.")
      .Set(UnixSeconds(std::chrono::system_clock::now()));
  const auto started = std::chrono::steady_clock::now();
  return ScopedMetricsCollector(registry, [started](MetricsRegistry& r) { CollectProcess(r, started); });
}

} // namespace pp::core
