#include "core/net/BackendGuestLlmClient.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

TEST(BackendGuestLlmClientTest, ResolvePrefersRegisteredOverGuest) {
  EXPECT_EQ(ResolveBackendLlmApiKey("brf_llm_a", "brf_guest_b"), "brf_llm_a");
  EXPECT_EQ(ResolveBackendLlmApiKey("", "brf_guest_b"), "brf_guest_b");
  EXPECT_EQ(ResolveBackendLlmApiKey("", ""), "");
}

TEST(BackendGuestLlmClientTest, MintRequiresBaseUrl) {
  auto missing = MintBackendGuestLlmKey("");
  ASSERT_FALSE(static_cast<bool>(missing));
}

} // namespace
} // namespace pp::core
