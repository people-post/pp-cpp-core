#include "core/product/ConfigSectionsJson.h"

#include "common/Logger.h"
#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <chrono>
#include <memory>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using std::chrono::microseconds;
using std::chrono::milliseconds;

/** The warnings the config's logger emits while one test runs (the logger keeps its handlers: one, added once). */
struct ConfigWarnings : logging::Handler {
  void emit(logging::Level level, const std::string&, const std::string& message) override {
    if (level >= logging::Level::WARNING) {
      lines.push_back(message);
    }
  }
  std::vector<std::string> lines;

  static ConfigWarnings& Fresh() {
    static const std::shared_ptr<ConfigWarnings> capture = [] {
      auto made = std::make_shared<ConfigWarnings>();
      logging::getLogger("Config").addHandler(made);
      return made;
    }();
    capture->lines.clear();
    return *capture;
  }
};

MeshConfig ReadMesh(const std::string& json) {
  auto object = common::ParseObject(json);
  EXPECT_TRUE(object.isOk()) << json;
  MeshConfig config;
  if (object.isOk()) {
    MeshConfigFromObject(object.value(), config);
  }
  return config;
}

TEST(ConfigSectionsJsonTest, LimitsRoundTripEveryKey) {
  MeshConfig config;
  config.limits.max_links = 20000;
  config.limits.max_pending_inbound = 4000;
  config.limits.per_source = 128;
  config.limits.max_sources = 8192;
  config.limits.per_association = 200;
  config.limits.opens = 0; // an Amp budget off
  config.limits.min_rekey_interval = milliseconds(5000);
  config.limits.unanswered_send_window = milliseconds(12000);
  config.limits.turn_budget = microseconds(2500);
  config.limits.active_heartbeat = milliseconds(400);
  config.limits.standby_heartbeat = milliseconds(8000);
  config.limits.active_silence_failover = milliseconds(1200);
  config.limits.active_silence_lost = milliseconds(2500);
  config.limits.reconnect_window = milliseconds(20000);
  config.limits.migrate_timeout = milliseconds(4000);

  const Object written = MeshConfigToObject(config);
  const Object* limits = written.getObject("limits");
  ASSERT_NE(limits, nullptr);
  EXPECT_EQ(limits->getIf<int64_t>("max_links"), 20000);
  EXPECT_EQ(limits->getIf<int64_t>("opens"), 0);
  EXPECT_EQ(limits->getIf<int64_t>("min_rekey_interval_ms"), 5000);
  EXPECT_EQ(limits->getIf<int64_t>("unanswered_send_window_ms"), 12000);
  EXPECT_EQ(limits->getIf<int64_t>("turn_budget_us"), 2500);
  EXPECT_EQ(limits->getIf<int64_t>("migrate_timeout_ms"), 4000);

  MeshConfig parsed = ReadMesh(common::DumpJson(written));
  EXPECT_EQ(parsed.limits.max_links, 20000u);
  EXPECT_EQ(parsed.limits.max_pending_inbound, 4000u);
  EXPECT_EQ(parsed.limits.per_source, 128u);
  EXPECT_EQ(parsed.limits.max_sources, 8192u);
  EXPECT_EQ(parsed.limits.per_association, 200u);
  EXPECT_EQ(parsed.limits.opens, 0u);
  EXPECT_EQ(parsed.limits.min_rekey_interval, milliseconds(5000));
  EXPECT_EQ(parsed.limits.unanswered_send_window, milliseconds(12000));
  EXPECT_EQ(parsed.limits.turn_budget, microseconds(2500));
  EXPECT_EQ(parsed.limits.active_heartbeat, milliseconds(400));
  EXPECT_EQ(parsed.limits.standby_heartbeat, milliseconds(8000));
  EXPECT_EQ(parsed.limits.active_silence_failover, milliseconds(1200));
  EXPECT_EQ(parsed.limits.active_silence_lost, milliseconds(2500));
  EXPECT_EQ(parsed.limits.reconnect_window, milliseconds(20000));
  EXPECT_EQ(parsed.limits.migrate_timeout, milliseconds(4000));
}

// The live paths' five timers are read into the host's settings beside MeshLimits' (DG008 § 2.6): the same keys and
// ranges, both filled; the reconnect window is MeshLimits' only.
TEST(ConfigSectionsJsonTest, PathTimersAreReadBesideTheLimits) {
  const MeshConfig config = ReadMesh(R"({ "limits": {
      "active_heartbeat_ms": 400, "standby_heartbeat_ms": 8000, "active_silence_failover_ms": 1200,
      "active_silence_lost_ms": 2500, "reconnect_window_ms": 20000, "migrate_timeout_ms": 0 } })");
  EXPECT_EQ(config.path_timers.active_heartbeat, milliseconds(400));
  EXPECT_EQ(config.path_timers.standby_heartbeat, milliseconds(8000));
  EXPECT_EQ(config.path_timers.active_silence_failover, milliseconds(1200));
  EXPECT_EQ(config.path_timers.active_silence_lost, milliseconds(2500));
  EXPECT_FALSE(config.path_timers.migrate_timeout) << "a timer is positive, here as in the limits";
  EXPECT_EQ(config.limits.active_heartbeat, config.path_timers.active_heartbeat);
  EXPECT_EQ(config.limits.active_silence_lost, config.path_timers.active_silence_lost);
  EXPECT_FALSE(config.limits.migrate_timeout);
  EXPECT_EQ(config.limits.reconnect_window, milliseconds(20000));
}

// What was read is written as it was: the limits' keys, once each, in the writer's order.
TEST(ConfigSectionsJsonTest, AReadFileWritesTheSameLimits) {
  const MeshConfig config =
      ReadMesh(R"({ "limits": { "migrate_timeout_ms": 4000, "max_links": 100, "active_heartbeat_ms": 400 } })");
  const Object object = MeshConfigToObject(config);
  const Object* written = object.getObject("limits");
  ASSERT_NE(written, nullptr);
  EXPECT_EQ(common::DumpJson(*written), R"({"max_links":100,"active_heartbeat_ms":400,"migrate_timeout_ms":4000})");
}

// A writer that sets only the host settings' timers still has them written, under the limits' keys.
TEST(ConfigSectionsJsonTest, PathTimersAloneAreWrittenUnderTheLimitsKeys) {
  MeshConfig config;
  config.path_timers.standby_heartbeat = milliseconds(9000);
  config.limits.active_heartbeat = milliseconds(300);
  config.path_timers.active_heartbeat = milliseconds(700);
  const Object written = MeshConfigToObject(config);
  const Object* limits = written.getObject("limits");
  ASSERT_NE(limits, nullptr);
  EXPECT_EQ(limits->getIf<int64_t>("standby_heartbeat_ms"), 9000);
  EXPECT_EQ(limits->getIf<int64_t>("active_heartbeat_ms"), 300) << "a limit set is written as it was";
  EXPECT_FALSE(limits->contains("migrate_timeout_ms"));
}

// Both hold a timer read from the file, so clearing it in one leaves the other's to be written (MeshConfig::path_timers).
TEST(ConfigSectionsJsonTest, ATimerReadIsClearedInBoth) {
  MeshConfig config = ReadMesh(R"({ "limits": { "max_links": 100, "active_heartbeat_ms": 400 } })");
  config.limits.active_heartbeat.reset();
  const Object kept = MeshConfigToObject(config);
  const Object* limits = kept.getObject("limits");
  ASSERT_NE(limits, nullptr);
  EXPECT_EQ(limits->getIf<int64_t>("active_heartbeat_ms"), 400) << "the path timer still holds it";

  config.path_timers.active_heartbeat.reset();
  const Object cleared = MeshConfigToObject(config);
  limits = cleared.getObject("limits");
  ASSERT_NE(limits, nullptr);
  EXPECT_FALSE(limits->contains("active_heartbeat_ms"));
}

TEST(ConfigSectionsJsonTest, UnsetLimitsAreNotWritten) {
  MeshConfig config;
  EXPECT_FALSE(MeshConfigToObject(config).contains("limits")) << "no limit set: no key";

  config.limits.max_links = 100;
  const Object written = MeshConfigToObject(config);
  const Object* limits = written.getObject("limits");
  ASSERT_NE(limits, nullptr);
  EXPECT_TRUE(limits->contains("max_links"));
  EXPECT_FALSE(limits->contains("max_pending_inbound"));
  EXPECT_FALSE(limits->contains("turn_budget_us"));
  EXPECT_FALSE(limits->contains("active_heartbeat_ms"));
}

TEST(ConfigSectionsJsonTest, LimitsOutOfRangeStayUnset) {
  const MeshConfig config = ReadMesh(R"({ "limits": {
      "max_links": 0, "max_pending_inbound": -3, "per_source": "many", "max_sources": null,
      "per_association": 4294967296, "opens": 1.5, "turn_budget_us": 0, "active_heartbeat_ms": 0,
      "standby_heartbeat_ms": -1, "migrate_timeout_ms": 3000 } })");
  EXPECT_FALSE(config.limits.max_links) << "the link table is positive";
  EXPECT_FALSE(config.limits.max_pending_inbound) << "negative";
  EXPECT_FALSE(config.limits.per_source) << "not a number";
  EXPECT_FALSE(config.limits.max_sources) << "null";
  EXPECT_FALSE(config.limits.per_association) << "past uint32";
  EXPECT_FALSE(config.limits.opens) << "not an integer";
  EXPECT_EQ(config.limits.turn_budget, microseconds(0)) << "0 turns the turn budget off";
  EXPECT_FALSE(config.limits.active_heartbeat) << "a timer is positive";
  EXPECT_FALSE(config.limits.standby_heartbeat);
  EXPECT_EQ(config.limits.migrate_timeout, milliseconds(3000));
}

TEST(ConfigSectionsJsonTest, OldCapacityLinksIsReadAsMaxLinksWithAWarning) {
  ConfigWarnings& warnings = ConfigWarnings::Fresh();
  const MeshConfig config = ReadMesh(R"({ "capacity": { "links": 20000, "group_calls": 64 } })");
  EXPECT_EQ(config.limits.max_links, 20000u);
  EXPECT_EQ(config.capacity.group_calls, 64u);
  ASSERT_EQ(warnings.lines.size(), 1u);
  EXPECT_NE(warnings.lines[0].find("mesh.capacity.links"), std::string::npos) << warnings.lines[0];
  EXPECT_NE(warnings.lines[0].find("mesh.limits.max_links"), std::string::npos) << warnings.lines[0];
}

TEST(ConfigSectionsJsonTest, NewMaxLinksWinsOverTheOldKey) {
  ConfigWarnings& warnings = ConfigWarnings::Fresh();
  const MeshConfig config = ReadMesh(R"({ "capacity": { "links": 20000 }, "limits": { "max_links": 12000 } })");
  EXPECT_EQ(config.limits.max_links, 12000u);
  ASSERT_EQ(warnings.lines.size(), 1u) << "the old key is still named, to be removed";
  EXPECT_NE(warnings.lines[0].find("mesh.capacity.links"), std::string::npos) << warnings.lines[0];
}

TEST(ConfigSectionsJsonTest, OldCapacityLinksIsNeverWrittenBack) {
  ConfigWarnings::Fresh();
  const MeshConfig config = ReadMesh(R"({ "capacity": { "links": 20000, "bridges": 100 } })");
  const Object written = MeshConfigToObject(config);
  const Object* capacity = written.getObject("capacity");
  ASSERT_NE(capacity, nullptr);
  EXPECT_FALSE(capacity->contains("links"));
  EXPECT_EQ(capacity->getIf<int64_t>("bridges"), 100);
  const Object* limits = written.getObject("limits");
  ASSERT_NE(limits, nullptr);
  EXPECT_EQ(limits->getIf<int64_t>("max_links"), 20000);

  ConfigWarnings& warnings = ConfigWarnings::Fresh();
  const MeshConfig again = ReadMesh(common::DumpJson(written));
  EXPECT_EQ(again.limits.max_links, 20000u);
  EXPECT_TRUE(warnings.lines.empty()) << "the file written reads with no warning";
}

TEST(ConfigSectionsJsonTest, NoOldKeyNoWarning) {
  ConfigWarnings& warnings = ConfigWarnings::Fresh();
  const MeshConfig config = ReadMesh(R"({ "capacity": { "reservations": 40, "links": null } })");
  EXPECT_FALSE(config.limits.max_links);
  EXPECT_EQ(config.capacity.reservations, 40u);
  EXPECT_TRUE(warnings.lines.empty());
}

} // namespace
} // namespace pp::core
