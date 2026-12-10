// A renamed environment variable (core/base/RenamedEnv.h): the new name wins, the old one alone is still read with one
// warning naming the new one, neither is null.
#include "core/base/RenamedEnv.h"

#include "common/Logger.h"
#include "core/base/testing/ScopedEnv.h"
#include "core/types/CommonNames.h"

#include <gtest/gtest.h>

#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace pp::core {
namespace {

using test::ScopedEnv;

/** Every line logged on the "Env" logger. */
class EnvLines : public logging::Handler {
public:
  void emit(logging::Level /*level*/, const std::string& /*logger*/, const std::string& message) override {
    const std::lock_guard<std::mutex> lock(mutex_);
    lines_.push_back(message);
  }
  std::vector<std::string> Taken() {
    const std::lock_guard<std::mutex> lock(mutex_);
    return std::exchange(lines_, {});
  }

private:
  std::mutex mutex_;
  std::vector<std::string> lines_;
};

EnvLines& Lines() {
  static const std::shared_ptr<EnvLines> lines = [] {
    auto handler = std::make_shared<EnvLines>();
    logging::getLogger("Env").addHandler(handler);
    return handler;
  }();
  return *lines;
}

TEST(RenamedEnvTest, TheNewNameWinsOverTheOld) {
  ScopedEnv now("PP_TEST_RENAMED_A", "new");
  ScopedEnv before("PP_TEST_OLD_A", "old");
  Lines().Taken();
  EXPECT_STREQ(ReadRenamedEnv("PP_TEST_RENAMED_A", "PP_TEST_OLD_A"), "new");
  EXPECT_TRUE(Lines().Taken().empty()) << "the new name set: no warning";
}

TEST(RenamedEnvTest, TheOldNameAloneIsReadAndWarnedOnce) {
  ScopedEnv now("PP_TEST_RENAMED_B", nullptr);
  ScopedEnv before("PP_TEST_OLD_B", "a-secret-value");
  Lines().Taken();
  EXPECT_STREQ(ReadRenamedEnv("PP_TEST_RENAMED_B", "PP_TEST_OLD_B"), "a-secret-value");
  EXPECT_STREQ(ReadRenamedEnv("PP_TEST_RENAMED_B", "PP_TEST_OLD_B"), "a-secret-value");
  const std::vector<std::string> lines = Lines().Taken();
  ASSERT_EQ(lines.size(), 1u) << "once per variable per process";
  EXPECT_NE(lines[0].find("PP_TEST_OLD_B"), std::string::npos) << lines[0];
  EXPECT_NE(lines[0].find("set PP_TEST_RENAMED_B"), std::string::npos) << "names the new one: " << lines[0];
  EXPECT_EQ(lines[0].find("a-secret-value"), std::string::npos) << "never the value (it may be a PIN)";
}

TEST(RenamedEnvTest, NeitherSetOrEmptyIsNull) {
  ScopedEnv now("PP_TEST_RENAMED_C", nullptr);
  ScopedEnv before("PP_TEST_OLD_C", nullptr);
  EXPECT_EQ(ReadRenamedEnv("PP_TEST_RENAMED_C", "PP_TEST_OLD_C"), nullptr);
#if !defined(_WIN32) // Windows cannot hold an empty variable: setting one to "" unsets it.
  ScopedEnv empty("PP_TEST_RENAMED_C", "");
  ScopedEnv empty_old("PP_TEST_OLD_C", "");
  EXPECT_EQ(ReadRenamedEnv("PP_TEST_RENAMED_C", "PP_TEST_OLD_C"), nullptr);
#endif
}

TEST(RenamedEnvTest, AnEmptyNewNameFallsBackToTheOld) {
  ScopedEnv now("PP_TEST_RENAMED_D", "");
  ScopedEnv before("PP_TEST_OLD_D", "old");
  EXPECT_STREQ(ReadRenamedEnv("PP_TEST_RENAMED_D", "PP_TEST_OLD_D"), "old");
}

} // namespace
} // namespace pp::core
