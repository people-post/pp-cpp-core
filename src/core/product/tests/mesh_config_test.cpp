#include "core/product/MeshConfig.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

// A phone is always a mesh client; a desktop is a node when node_enabled.
TEST(MeshConfigTest, APhoneIsAlwaysAClient) {
  MeshConfig config;
  config.node_enabled = true;
  EXPECT_EQ(MeshRoleOf(EffectiveMeshConfig(config, /*mobile=*/true)), MeshRole::Client);
  EXPECT_FALSE(EffectiveMeshConfig(config, true).node_enabled) << "readers of the effective config see a client";
  EXPECT_EQ(MeshRoleOf(EffectiveMeshConfig(config, /*mobile=*/false)), MeshRole::Node);
  config.node_enabled = false;
  EXPECT_EQ(MeshRoleOf(EffectiveMeshConfig(config, false)), MeshRole::Client);
}

} // namespace
} // namespace pp::core
