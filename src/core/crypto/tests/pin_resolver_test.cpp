// The profile PIN from the command line, else PP_PIN (formerly PP_BROWSER_PIN, still read with a warning).
#include "core/crypto/PinResolver.h"

#include "core/base/testing/ScopedEnv.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

using test::ScopedEnv;

TEST(PinResolverTest, TheCommandLineWinsOverTheEnvironment) {
  ScopedEnv pin("PP_PIN", "2222");
  auto resolved = PinResolver::Resolve("1111");
  ASSERT_TRUE(resolved);
  EXPECT_EQ(resolved->Reveal(), "1111");
}

TEST(PinResolverTest, TheNewNameWinsOverTheOld) {
  ScopedEnv pin("PP_PIN", "2222");
  ScopedEnv old_pin("PP_BROWSER_PIN", "3333");
  auto resolved = PinResolver::Resolve("");
  ASSERT_TRUE(resolved);
  EXPECT_EQ(resolved->Reveal(), "2222");
}

TEST(PinResolverTest, TheOldNameAloneIsStillRead) {
  ScopedEnv pin("PP_PIN", nullptr);
  ScopedEnv old_pin("PP_BROWSER_PIN", "3333");
  auto resolved = PinResolver::Resolve("");
  ASSERT_TRUE(resolved);
  EXPECT_EQ(resolved->Reveal(), "3333");
}

TEST(PinResolverTest, NeitherIsNoPin) {
  ScopedEnv pin("PP_PIN", nullptr);
  ScopedEnv old_pin("PP_BROWSER_PIN", nullptr);
  EXPECT_FALSE(PinResolver::Resolve(""));
  EXPECT_FALSE(PinResolver::Require(""));
}

} // namespace
} // namespace pp::core
