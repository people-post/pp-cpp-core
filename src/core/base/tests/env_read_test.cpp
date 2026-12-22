// Typed reads of a host's environment (core/base/EnvRead.h): on/off, counts and durations in range, a count under its
// old name. A bad value keeps what the host had, and the warning says why, word for word.
#include "core/base/EnvRead.h"

#include "common/Logger.h"
#include "core/base/testing/ScopedEnv.h"

#include <gtest/gtest.h>

#include <chrono>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace pp::core {
namespace {

using test::ScopedEnv;

/** Every line logged on the "Config" logger, its text alone. */
class ConfigLines : public logging::Handler {
public:
  void emit(logging::Level /*level*/, const std::string& /*logger*/, const std::string& message) override {
    const std::lock_guard<std::mutex> lock(mutex_);
    const std::string tag = "[Config] "; // the text after the line's time, level and logger
    const size_t at = message.find(tag);
    lines_.push_back(at == std::string::npos ? message : message.substr(at + tag.size()));
  }
  std::vector<std::string> Taken() {
    const std::lock_guard<std::mutex> lock(mutex_);
    return std::exchange(lines_, {});
  }

private:
  std::mutex mutex_;
  std::vector<std::string> lines_;
};

ConfigLines& Lines() {
  static const std::shared_ptr<ConfigLines> lines = [] {
    auto handler = std::make_shared<ConfigLines>();
    logging::getLogger("Config").addHandler(handler);
    return handler;
  }();
  return *lines;
}

TEST(EnvReadTest, AnEmptyVariableIsUnset) {
  ScopedEnv set("PP_TEST_ENV_READ_SET", "x");
  ScopedEnv empty("PP_TEST_ENV_READ_EMPTY", "");
  ScopedEnv unset("PP_TEST_ENV_READ_UNSET", nullptr);
  EXPECT_STREQ(EnvOrNull("PP_TEST_ENV_READ_SET"), "x");
  EXPECT_EQ(EnvOrNull("PP_TEST_ENV_READ_EMPTY"), nullptr);
  EXPECT_EQ(EnvOrNull("PP_TEST_ENV_READ_UNSET"), nullptr);
}

TEST(EnvReadTest, ParsesOnAndOff) {
  EXPECT_EQ(ParseBoolEnv("1"), true);
  EXPECT_EQ(ParseBoolEnv("TRUE"), true);
  EXPECT_EQ(ParseBoolEnv(" yes "), true);
  EXPECT_EQ(ParseBoolEnv("on"), true);
  EXPECT_EQ(ParseBoolEnv("0"), false);
  EXPECT_EQ(ParseBoolEnv("No"), false);
  EXPECT_EQ(ParseBoolEnv("off"), false);
  EXPECT_EQ(ParseBoolEnv("False"), false);
  EXPECT_FALSE(ParseBoolEnv("").has_value());
  EXPECT_FALSE(ParseBoolEnv("   ").has_value());
  EXPECT_FALSE(ParseBoolEnv("maybe").has_value());
}

TEST(EnvReadTest, ALimitIsAWholeNumberInItsRange) {
  EXPECT_EQ(ParseLimit("20000", LimitRange::Positive, 1 << 20), std::optional<int64_t>(20000));
  EXPECT_FALSE(ParseLimit("0", LimitRange::Positive, 10).has_value()) << "positive: 0 is out";
  EXPECT_EQ(ParseLimit("0", LimitRange::NonNegative, 10), std::optional<int64_t>(0)) << "0: that limit off";
  EXPECT_FALSE(ParseLimit("-1", LimitRange::NonNegative, 10).has_value());
  EXPECT_FALSE(ParseLimit("12x", LimitRange::NonNegative, 100).has_value()) << "trailing text";
  EXPECT_FALSE(ParseLimit("x", LimitRange::NonNegative, 100).has_value());
  EXPECT_FALSE(ParseLimit("11", LimitRange::NonNegative, 10).has_value()) << "over max";
  EXPECT_FALSE(ParseLimit("99999999999999999999999", LimitRange::NonNegative, INT64_MAX).has_value());
}

TEST(EnvReadTest, ACountComesFromTheEnvironmentOrStaysWithAWarning) {
  ScopedEnv links("PP_TEST_ENV_READ_LINKS", "20000");
  ScopedEnv pending("PP_TEST_ENV_READ_PENDING", "0");
  ScopedEnv opens("PP_TEST_ENV_READ_OPENS", "0");
  ScopedEnv wide("PP_TEST_ENV_READ_WIDE", "4294967296");
  ScopedEnv unset("PP_TEST_ENV_READ_COUNT_UNSET", nullptr);
  Lines().Taken();

  std::optional<size_t> max_links;
  ApplyLimitCountEnv("PP_TEST_ENV_READ_LINKS", LimitRange::Positive, max_links);
  EXPECT_EQ(max_links, std::optional<size_t>(20000));

  std::optional<size_t> max_pending = 64;
  ApplyLimitCountEnv("PP_TEST_ENV_READ_PENDING", LimitRange::Positive, max_pending);
  EXPECT_EQ(max_pending, std::optional<size_t>(64)) << "positive: 0 keeps the host's";

  std::optional<uint32_t> budget;
  ApplyLimitCountEnv("PP_TEST_ENV_READ_OPENS", LimitRange::NonNegative, budget);
  EXPECT_EQ(budget, std::optional<uint32_t>(0)) << "0: that budget off";

  std::optional<uint32_t> narrow = 512;
  ApplyLimitCountEnv("PP_TEST_ENV_READ_WIDE", LimitRange::NonNegative, narrow);
  EXPECT_EQ(narrow, std::optional<uint32_t>(512)) << "over the count's type keeps the host's";

  std::optional<size_t> untouched;
  ApplyLimitCountEnv("PP_TEST_ENV_READ_COUNT_UNSET", LimitRange::Positive, untouched);
  EXPECT_FALSE(untouched.has_value()) << "unset stays unset";

  EXPECT_EQ(Lines().Taken(), (std::vector<std::string>{
                                 "PP_TEST_ENV_READ_PENDING=0 is not a positive whole number: ignored",
                                 "PP_TEST_ENV_READ_WIDE=4294967296 is not a non-negative whole number: ignored",
                             }));
}

TEST(EnvReadTest, ADurationComesFromTheEnvironmentOrStaysWithAWarning) {
  ScopedEnv rekey("PP_TEST_ENV_READ_REKEY_MS", "5000");
  ScopedEnv off("PP_TEST_ENV_READ_OFF_MS", "0");
  ScopedEnv negative("PP_TEST_ENV_READ_NEGATIVE_MS", "-1");
  Lines().Taken();

  std::optional<std::chrono::milliseconds> interval;
  ApplyLimitDurationEnv("PP_TEST_ENV_READ_REKEY_MS", interval);
  EXPECT_EQ(interval, std::optional<std::chrono::milliseconds>(5000));

  std::optional<std::chrono::microseconds> window = std::chrono::microseconds(30);
  ApplyLimitDurationEnv("PP_TEST_ENV_READ_OFF_MS", window);
  EXPECT_EQ(window, std::optional<std::chrono::microseconds>(0)) << "0: off";

  std::optional<std::chrono::milliseconds> kept = std::chrono::milliseconds(30000);
  ApplyLimitDurationEnv("PP_TEST_ENV_READ_NEGATIVE_MS", kept);
  EXPECT_EQ(kept, std::optional<std::chrono::milliseconds>(30000)) << "negative keeps the host's";

  EXPECT_EQ(Lines().Taken(), (std::vector<std::string>{
                                 "PP_TEST_ENV_READ_NEGATIVE_MS=-1 is not a non-negative whole number: ignored",
                             }));
}

// A setup not yet renamed keeps working, warned, until the new name is set.
TEST(EnvReadTest, ACountUnderItsOldNameIsReadUnlessTheNewOneIsSet) {
  ScopedEnv now("PP_TEST_ENV_READ_NEW", nullptr);
  ScopedEnv before("PP_TEST_ENV_READ_OLD", "20000");
  Lines().Taken();
  EXPECT_EQ(ReadOldNameCountEnv("PP_TEST_ENV_READ_OLD", "PP_TEST_ENV_READ_NEW", LimitRange::Positive),
            std::optional<int64_t>(20000));
  EXPECT_EQ(Lines().Taken(), (std::vector<std::string>{
                                 "PP_TEST_ENV_READ_OLD is deprecated: read as PP_TEST_ENV_READ_NEW=20000; rename it",
                             }));

  {
    ScopedEnv set("PP_TEST_ENV_READ_NEW", "30000");
    EXPECT_FALSE(ReadOldNameCountEnv("PP_TEST_ENV_READ_OLD", "PP_TEST_ENV_READ_NEW", LimitRange::Positive));
    EXPECT_EQ(Lines().Taken(), (std::vector<std::string>{
                                   "PP_TEST_ENV_READ_OLD is ignored: PP_TEST_ENV_READ_NEW is set; remove the old name",
                               }));
  }

  ScopedEnv bad("PP_TEST_ENV_READ_OLD", "-5");
  EXPECT_FALSE(ReadOldNameCountEnv("PP_TEST_ENV_READ_OLD", "PP_TEST_ENV_READ_NEW", LimitRange::Positive));
  EXPECT_EQ(Lines().Taken(), (std::vector<std::string>{
                                 "PP_TEST_ENV_READ_OLD=-5 is deprecated and not a positive whole number: ignored "
                                 "(use PP_TEST_ENV_READ_NEW)",
                             }));

  ScopedEnv gone("PP_TEST_ENV_READ_OLD", nullptr);
  EXPECT_FALSE(ReadOldNameCountEnv("PP_TEST_ENV_READ_OLD", "PP_TEST_ENV_READ_NEW", LimitRange::Positive));
  EXPECT_TRUE(Lines().Taken().empty()) << "unset: nothing said";
}

} // namespace
} // namespace pp::core
