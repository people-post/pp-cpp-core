// A host process's own metrics (core/product/status/ProcessMetrics.h): the build's identity and start time once, the
// process's uptime and resource use at each scrape, until the collector goes.
#include "core/product/status/ProcessMetrics.h"

#include "core/product/AppVersion.h"
#include "core/product/BuildInfo.h"

#include <gtest/gtest.h>

#include <string>

namespace pp::core {
namespace {

TEST(ProcessMetricsTest, TheBuildAndTheProcessAreScraped) {
  MetricsRegistry registry;
  ScopedMetricsCollector collector = RegisterProcessMetrics(registry);
  const std::string text = registry.RenderPrometheus();
  EXPECT_NE(text.find(std::string("pp_build_info{version=\"") + AppVersionString() + "\",commit=\"" + BuildCommit() +
                      "\",tag=\"" + BuildTag() + "\"} 1"),
            std::string::npos)
      << text;
  EXPECT_NE(text.find("# TYPE pp_process_start_time_seconds gauge"), std::string::npos);
  EXPECT_NE(text.find("# TYPE pp_process_uptime_seconds gauge"), std::string::npos);
#if defined(__linux__)
  EXPECT_NE(text.find("# TYPE pp_process_resident_memory_bytes gauge"), std::string::npos) << "the OS says";
#endif
  collector.Reset();
  EXPECT_EQ(MetricsRegistry().RenderPrometheus().find("pp_process_uptime_seconds"), std::string::npos);
}

} // namespace
} // namespace pp::core
