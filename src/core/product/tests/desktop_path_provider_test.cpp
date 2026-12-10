#include "core/product/internal/DesktopPathProvider.h"

#include "core/base/ProductIdentity.h"
#include "core/base/testing/ScopedEnv.h"
#include "core/product/DeploymentProfile.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <string>

namespace {

using pp::core::test::ScopedEnv;

void ExpectPathEq(const std::string& actual, const std::string& expected) {
  EXPECT_EQ(std::filesystem::path(actual), std::filesystem::path(expected));
}

} // namespace

#if defined(_WIN32)

TEST(DesktopPathProviderTest, ConfigDirUsesAppData) {
  ScopedEnv appdata("APPDATA", "C:/tmp/pp-cpp-core-appdata");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.ConfigDir(), "C:/tmp/pp-cpp-core-appdata/pp");
}

TEST(DesktopPathProviderTest, DataDirUsesLocalAppData) {
  ScopedEnv local("LOCALAPPDATA", "C:/tmp/pp-cpp-core-local");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.DataDir(""), "C:/tmp/pp-cpp-core-local/pp");
}

TEST(DesktopPathProviderTest, ExpandsTildeUnderUserProfile) {
  // ExpandHome prefers HOME; unset it so USERPROFILE is used for '~'.
  ScopedEnv home("HOME", nullptr);
  ScopedEnv profile("USERPROFILE", "C:/tmp/pp-cpp-core-home");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.DataDir("~/custom-data"), "C:/tmp/pp-cpp-core-home/custom-data");
}

#elif defined(__APPLE__)

TEST(DesktopPathProviderTest, ConfigDirUsesApplicationSupport) {
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.ConfigDir(), "/tmp/pp-cpp-core-test-home/Library/Application Support/pp");
}

TEST(DesktopPathProviderTest, DataDirUsesApplicationSupportData) {
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.DataDir(""), "/tmp/pp-cpp-core-test-home/Library/Application Support/pp/data");
}

TEST(DesktopPathProviderTest, ExpandsTildeUnderHome) {
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.DataDir("~/custom-data"), "/tmp/pp-cpp-core-test-home/custom-data");
}

#else

TEST(DesktopPathProviderTest, ConfigDirUsesXdgConfigHome) {
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  ScopedEnv xdg("XDG_CONFIG_HOME", "/tmp/pp-cpp-core-xdg-config");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.ConfigDir(), "/tmp/pp-cpp-core-xdg-config/pp");
}

TEST(DesktopPathProviderTest, DataDirUsesXdgDataHome) {
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  ScopedEnv xdg("XDG_DATA_HOME", "/tmp/pp-cpp-core-xdg-data");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.DataDir(""), "/tmp/pp-cpp-core-xdg-data/pp");
}

TEST(DesktopPathProviderTest, ExpandsTildeUnderHome) {
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  pp::core::DesktopPathProvider provider;
  ExpectPathEq(provider.DataDir("~/custom-data"), "/tmp/pp-cpp-core-test-home/custom-data");
}

#endif

// Core names no app: the folder is the app's (ProductIdentity), "pp" when it sets none.
TEST(DesktopPathProviderTest, TheFolderIsNamedByTheProductIdentity) {
#if defined(_WIN32)
  ScopedEnv root("APPDATA", "C:/tmp/pp-cpp-core-appdata");
#else
  ScopedEnv home("HOME", "/tmp/pp-cpp-core-test-home");
  ScopedEnv xdg("XDG_CONFIG_HOME", "/tmp/pp-cpp-core-xdg-config");
#endif
  pp::core::DesktopPathProvider provider;
  EXPECT_STREQ(pp::core::ProductDirBasename(), "pp");
  EXPECT_EQ(std::filesystem::path(provider.ConfigDir()).filename(), "pp");
  pp::core::SetProductIdentity({.dir_name = "an-app"});
  EXPECT_STREQ(pp::core::ProductDirBasename(), "an-app");
  EXPECT_EQ(std::filesystem::path(provider.ConfigDir()).filename(), "an-app");
  pp::core::ResetProductIdentityForTest();
}
