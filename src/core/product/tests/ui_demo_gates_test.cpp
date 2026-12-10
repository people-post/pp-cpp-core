// The UI demo app's gates (DEV/PLAN-ui-demo-data.md). The decisions are plain functions with the demo flag passed in,
// so the normal build covers what the demo build does; kUiDemoBuild only decides what the call sites pass.
#include "core/product/DeploymentProfile.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

TEST(UiDemoGatesTest, DemoOriginIsEmptyWhateverTheEnvironmentSays) {
  const CompiledOrigins compiled{.prod = "https://prod.example.test", .staging = "https://qa.example.test"};
  EXPECT_EQ(ResolveBackendOrigin(true, "https://backend.example.test", BackendEnv::Prod, compiled), "");
  EXPECT_EQ(ResolveBackendOrigin(true, "https://backend.example.test", BackendEnv::Staging, compiled), "");
  EXPECT_EQ(ResolveBackendOrigin(true, nullptr, BackendEnv::Custom, compiled), "");
  EXPECT_EQ(ResolveBackendOrigin(true, nullptr, BackendEnv::Prod, compiled), "");
}

TEST(UiDemoGatesTest, NormalOriginStillPrefersTheEnvironmentAndDropsTrailingSlashes) {
  const CompiledOrigins compiled{.prod = "https://prod.example.test", .staging = "https://qa.example.test"};
  EXPECT_EQ(ResolveBackendOrigin(false, "https://backend.example.test//", BackendEnv::Prod, compiled),
            "https://backend.example.test");
  EXPECT_EQ(ResolveBackendOrigin(false, "", BackendEnv::Prod, compiled), "https://prod.example.test");
  EXPECT_EQ(ResolveBackendOrigin(false, nullptr, BackendEnv::Staging, compiled), "https://qa.example.test");
}

TEST(UiDemoGatesTest, DemoIgnoresTheStreamUrlOverrideAndNormalKeepsIt) {
  EXPECT_EQ(ResolveBackendLlmStreamUrlOverride(true, "http://127.0.0.1:9/stream"), "");
  EXPECT_EQ(ResolveBackendLlmStreamUrlOverride(false, "http://127.0.0.1:9/stream"), "http://127.0.0.1:9/stream");
  EXPECT_EQ(ResolveBackendLlmStreamUrlOverride(false, nullptr), "");
}

TEST(UiDemoGatesTest, DemoHidesChangePin) {
  EXPECT_FALSE(ChangePinVisible(true));
  EXPECT_TRUE(ChangePinVisible(false));
}

TEST(UiDemoGatesTest, DemoHidesTheMockReplyBanner) {
  EXPECT_FALSE(MockReplyBannerVisible(true));
  EXPECT_TRUE(MockReplyBannerVisible(false));
}

TEST(UiDemoGatesTest, DemoHidesThePeerLinkStatus) {
  EXPECT_FALSE(PeerLinkStatusVisible(true));
  EXPECT_TRUE(PeerLinkStatusVisible(false));
}

TEST(UiDemoGatesTest, DemoUploadsNothing) {
  EXPECT_FALSE(UploadAllowed(true));
  EXPECT_TRUE(UploadAllowed(false));
}

TEST(UiDemoGatesTest, TheSenderIsNotCalledInTheDemo) {
  int calls = 0;
  const auto sender = [&calls] { ++calls; }; // stands in for the diagnostics POST and the crash-report worker
  EXPECT_FALSE(RunIfUploadAllowed(true, sender));
  EXPECT_EQ(calls, 0);
  EXPECT_TRUE(RunIfUploadAllowed(false, sender));
  EXPECT_EQ(calls, 1);
}

TEST(UiDemoGatesTest, DemoHidesTheBackendSwitch) {
  EXPECT_FALSE(BackendSwitchVisible(true));
  EXPECT_TRUE(BackendSwitchVisible(false));
}

} // namespace
} // namespace pp::core
