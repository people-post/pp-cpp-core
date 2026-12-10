#include "core/base/ProductIdentity.h"
#include "core/diagnostics/internal/CrashBreadcrumbs.h"
#include "core/diagnostics/CrashDump.h"
#include "core/diagnostics/CrashReportEnvelope.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <string>

#if !defined(_WIN32)
#include <csignal>
#include <fcntl.h>
#include <unistd.h>
#endif

namespace {

std::string TempDir() {
  const auto base = std::filesystem::temp_directory_path() / "pp-cpp-core-crash-dump-test";
  std::error_code ec;
  std::filesystem::remove_all(base, ec);
  std::filesystem::create_directories(base, ec);
  return base.string();
}

} // namespace

TEST(CrashBreadcrumbs, SnapshotKeepsRecentLines) {
  for (int i = 0; i < 5; ++i) {
    pp::core::CrashBreadcrumbs::Append("line-" + std::to_string(i));
  }
  const auto snap = pp::core::CrashBreadcrumbs::Snapshot();
  ASSERT_FALSE(snap.empty());
  EXPECT_NE(snap.back().find("line-4"), std::string::npos);
}

TEST(CrashDump, WriteReadClearPending) {
  const std::string dir = TempDir();
  EXPECT_FALSE(pp::core::CrashDump::HasPending(dir));

  pp::core::CrashBreadcrumbs::Append("[E] CallStack: before-dump");
  pp::core::CrashDump::WritePending(dir, "unit-test");
  ASSERT_TRUE(pp::core::CrashDump::HasPending(dir));

  const std::string body = pp::core::CrashDump::ReadPending(dir);
  EXPECT_EQ(body.rfind("pp crash dump\n", 0), 0u) << "no app named one: the neutral title";
  EXPECT_NE(body.find("reason=unit-test"), std::string::npos);
  EXPECT_NE(body.find("before-dump"), std::string::npos);
  EXPECT_NE(body.find("version="), std::string::npos);
  EXPECT_NE(body.find("os="), std::string::npos);

  pp::core::CrashDump::ClearPending(dir);
  EXPECT_FALSE(pp::core::CrashDump::HasPending(dir));

  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

// The first line is the app's (ProductIdentity::crash_dump_title); core names no app.
TEST(CrashDump, TheFirstLineIsTheAppsTitle) {
  const std::string dir = TempDir();
  pp::core::SetProductIdentity({.crash_dump_title = "an-app crash dump"});
  pp::core::CrashDump::WritePending(dir, "unit-test");
  pp::core::ResetProductIdentityForTest();
  EXPECT_EQ(pp::core::CrashDump::ReadPending(dir).rfind("an-app crash dump\nproduct=", 0), 0u);
  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}

#if !defined(_WIN32)
TEST(CrashDump, NativeBacktraceListsFrames) {
  const std::string dir = TempDir();
  const std::string path = dir + "/backtrace.txt";
  const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
  ASSERT_GE(fd, 0);
  pp::core::CrashDump::WriteNativeBacktrace(fd);
  ::close(fd);

  std::ifstream in(path);
  const std::string body((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  const std::size_t tag = body.find("backtrace_frames=");
  ASSERT_NE(tag, std::string::npos) << body;
  EXPECT_GE(std::atoi(body.c_str() + tag + std::string("backtrace_frames=").size()), 3) << body;
#if defined(__ANDROID__)
  EXPECT_NE(body.find("frame 0 pc=0x"), std::string::npos) << body;
  EXPECT_NE(body.find(" off=0x"), std::string::npos) << body;
  EXPECT_NE(body.find(" module=/"), std::string::npos) << body;
#else
  // macOS / glibc print raw addresses only.
  EXPECT_NE(body.find("\n0x"), std::string::npos) << body;
#endif

  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}
#endif

#if !defined(_WIN32)
namespace {

/** Stands in for the system's crash handler (Android debuggerd): proves the signal reached it. */
constexpr int kPreviousHandlerExit = 42;
void PreviousAbortHandler(int) {
  ::_exit(kPreviousHandlerExit);
}

} // namespace

// An abort (fdsan, std::abort) writes the full dump — backtrace included — and is then handed
// to whoever handled SIGABRT before us, so the system's tombstone / crash report is not swallowed.
TEST(CrashDump, AbortWritesBacktraceThenHandsTheSignalBack) {
  const std::string dir = TempDir();
  GTEST_FLAG_SET(death_test_style, "threadsafe");
  EXPECT_EXIT(
      {
        ::signal(SIGABRT, PreviousAbortHandler);
        pp::core::CrashBreadcrumbs::Append("[W] Test: before-abort");
        pp::core::CrashDump::Install(dir, {"test-app", "9.9.9", "a1b2c3d4", "internal/141"});
        std::abort();
      },
      ::testing::ExitedWithCode(kPreviousHandlerExit), "");

  const std::string body = pp::core::CrashDump::ReadPending(dir);
  EXPECT_EQ(body.rfind("pp crash dump\nproduct=test-app", 0), 0u) << body;
  EXPECT_NE(body.find("product=test-app\nversion=9.9.9\ncommit=a1b2c3d4\ntag=internal/141\nos="), std::string::npos)
      << "the app's identity and build" << body;
  EXPECT_NE(body.find("reason=signal 6"), std::string::npos) << body;
  const std::size_t tag = body.find("backtrace_frames=");
  ASSERT_NE(tag, std::string::npos) << body;
  EXPECT_GE(std::atoi(body.c_str() + tag + std::string("backtrace_frames=").size()), 3) << body;
  EXPECT_NE(body.find("--- breadcrumbs ---"), std::string::npos) << body;
  EXPECT_NE(body.find("before-abort"), std::string::npos) << body;

  std::error_code ec;
  std::filesystem::remove_all(dir, ec);
}
#endif

// The dump is read by its `key=value` lines, never by its first line: a dump an older build wrote (its first line named
// the app it was) reads the same as one with today's title.
TEST(CrashReportEnvelope, BuildsFingerprintAndJson) {
  const std::string dump =
      "pp-browser crash dump\n"
      "product=pp\n"
      "version=1.0.0-rc14\n"
      "os=linux\n"
      "reason=signal 11\n"
      "0x1000\n"
      "0x2000\n"
      "--- breadcrumbs ---\n"
      "[E] CallStack: hop failed\n"
      "[I] Application: tick\n"
      "[E] CallStack: again\n";

  const pp::core::CrashReportEnvelope env = pp::core::BuildCrashReportEnvelope(dump);
  EXPECT_EQ(env.version, "1.0.0-rc14");
  EXPECT_EQ(env.os, "linux");
  EXPECT_EQ(env.reason, "signal 11");
  ASSERT_EQ(env.frames.size(), 2u);
  EXPECT_EQ(env.frames[0], "0x1000");
  ASSERT_EQ(env.breadcrumb_tags.size(), 2u);
  EXPECT_EQ(env.breadcrumb_tags[0], "CallStack");
  EXPECT_EQ(env.breadcrumb_tags[1], "Application");
  EXPECT_FALSE(env.fingerprint.empty());

  const pp::core::CrashReportEnvelope again = pp::core::BuildCrashReportEnvelope(dump);
  EXPECT_EQ(env.fingerprint, again.fingerprint);

  const std::string json = pp::core::CrashReportEnvelopeToJson(env);
  EXPECT_NE(json.find("\"fingerprint\""), std::string::npos);
  EXPECT_NE(json.find(env.fingerprint), std::string::npos);
}

TEST(CrashReportEnvelope, ResolveUrlPrefersOverride) {
  EXPECT_EQ(pp::core::ResolveCrashReportUploadUrl("https://backend.example.test/api/relay/",
                                                  "https://override.example/crash"),
            "https://override.example/crash");
  EXPECT_EQ(pp::core::ResolveCrashReportUploadUrl("https://backend.example.test/api/relay/", ""),
            "https://backend.example.test/api/relay/v1/crash-reports");
  EXPECT_TRUE(pp::core::ResolveCrashReportUploadUrl("", "").empty());
}
