// The names the app goes by where core writes them (core/base/ProductIdentity.h): neutral until the app sets its own.
#include "core/base/ProductIdentity.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

TEST(ProductIdentityTest, NoAppSetsOneTheNeutralDefaults) {
  ResetProductIdentityForTest();
  const ProductIdentity& identity = CurrentProductIdentity();
  EXPECT_EQ(identity.dir_name, "pp");
  EXPECT_EQ(identity.log_file_name, "pp.log");
  EXPECT_EQ(identity.log_tag, "pp");
  EXPECT_EQ(identity.crash_dump_title, "pp crash dump");
  EXPECT_EQ(identity.upgrade_url, "") << "no upgrade offered";
}

TEST(ProductIdentityTest, TheAppsIdentityIsReadBack) {
  SetProductIdentity({.dir_name = "an-app",
                      .log_file_name = "an-app.log",
                      .log_tag = "an-app",
                      .crash_dump_title = "an-app crash dump",
                      .upgrade_url = "https://example.org/releases"});
  const ProductIdentity& identity = CurrentProductIdentity();
  EXPECT_EQ(identity.dir_name, "an-app");
  EXPECT_EQ(identity.log_file_name, "an-app.log");
  EXPECT_EQ(identity.log_tag, "an-app");
  EXPECT_EQ(identity.crash_dump_title, "an-app crash dump");
  EXPECT_EQ(identity.upgrade_url, "https://example.org/releases");
  ResetProductIdentityForTest();
  EXPECT_EQ(CurrentProductIdentity().dir_name, "pp");
}

TEST(ProductIdentityTest, AnEmptyNameKeepsItsDefault) {
  SetProductIdentity({.dir_name = "", .log_file_name = "", .log_tag = "", .crash_dump_title = ""});
  const ProductIdentity& identity = CurrentProductIdentity();
  EXPECT_EQ(identity.dir_name, "pp") << "never the platform root itself";
  EXPECT_EQ(identity.log_file_name, "pp.log");
  EXPECT_EQ(identity.log_tag, "pp");
  EXPECT_EQ(identity.crash_dump_title, "pp crash dump");
  ResetProductIdentityForTest();
}

} // namespace
} // namespace pp::core
