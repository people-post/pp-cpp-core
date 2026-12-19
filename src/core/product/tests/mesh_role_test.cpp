#include "core/product/MeshRole.h"

#include <gtest/gtest.h>

TEST(MeshRoleTest, NormalizeFillsBootstrapPeers) {
  pp::core::MeshConfig config;
  config.bootstrap_peers.clear();
  pp::core::NormalizeMeshConfig(config);
  ASSERT_EQ(config.bootstrap_peers.size(), pp::core::kDefaultMeshBootstrapPeerCount);
  EXPECT_EQ(config.bootstrap_peers[0], pp::core::kDefaultMeshBootstrapPeers[0]);
  EXPECT_EQ(config.bootstrap_peers[1], pp::core::kDefaultMeshBootstrapPeers[1]);
  EXPECT_EQ(config.bootstrap_peers[0], pp::core::kDefaultMeshBootstrapPeer);
}

TEST(MeshRoleTest, NormalizeKeepsConfigBootstrapPeers) {
  pp::core::MeshConfig config;
  config.bootstrap_peers = {"/ip4/1.2.3.4/udp/443/adp/2/p2p/12D3KooWConfigOnly"};
  pp::core::NormalizeMeshConfig(config);
  ASSERT_EQ(config.bootstrap_peers.size(), 1u);
  EXPECT_EQ(config.bootstrap_peers[0], "/ip4/1.2.3.4/udp/443/adp/2/p2p/12D3KooWConfigOnly");
}

TEST(MeshRoleTest, NormalizeStripsRetiredBootstrapAndFillsDefaults) {
  pp::core::MeshConfig config;
  config.bootstrap_peers = {"/ip4/3.208.41.58/udp/443/adp/2/p2p/12D3KooWCmqCKgBL47m25WzUgiAPayf3GqKiRosmPvAqp2MQUFYR"};
  pp::core::NormalizeMeshConfig(config);
  ASSERT_EQ(config.bootstrap_peers.size(), pp::core::kDefaultMeshBootstrapPeerCount);
  EXPECT_EQ(config.bootstrap_peers[0], pp::core::kDefaultMeshBootstrapPeers[0]);
  EXPECT_EQ(config.bootstrap_peers[1], pp::core::kDefaultMeshBootstrapPeers[1]);
}

// A config.json that kept the two seeds destroyed in the 2026-10-30 fleet move drops them for
// today's defaults instead of spending ~8 s on each dead door.
TEST(MeshRoleTest, NormalizeDropsTheSeedsOfTheOldFleet) {
  pp::core::MeshConfig config;
  config.bootstrap_peers = {"/ip4/54.198.185.139/udp/443/adp/2/p2p/QmbgShE3J3G6fvEHqwTS5ooQiFnYn46rzn6cTexUGWdWaj",
                            "/ip4/44.218.209.223/udp/443/adp/2/p2p/Qmd2m4skBPf7YjPaAKcnhPuhzRv6wEnsf9QheZRANYGuM7"};
  pp::core::NormalizeMeshConfig(config);
  ASSERT_EQ(config.bootstrap_peers.size(), pp::core::kDefaultMeshBootstrapPeerCount);
  for (const std::string& peer : config.bootstrap_peers) {
    EXPECT_EQ(peer.find("54.198.185.139"), std::string::npos);
    EXPECT_EQ(peer.find("44.218.209.223"), std::string::npos);
  }
}

// A config.json written while every seed was a default keeps the live ones and drops the paused ones.
TEST(MeshRoleTest, NormalizeDropsThePausedSeeds) {
  pp::core::MeshConfig config;
  config.bootstrap_peers = {pp::core::kDefaultMeshBootstrapPeers[0]};
  for (std::size_t i = 0; i < pp::core::kPausedMeshBootstrapPeerCount; ++i) {
    config.bootstrap_peers.emplace_back(pp::core::kPausedMeshBootstrapPeers[i]);
  }
  pp::core::NormalizeMeshConfig(config);
  ASSERT_EQ(config.bootstrap_peers.size(), 1u);
  EXPECT_EQ(config.bootstrap_peers[0], pp::core::kDefaultMeshBootstrapPeers[0]);
}

// Only paused: the defaults fill in, and none of them is paused.
TEST(MeshRoleTest, NormalizeReplacesOnlyPausedSeedsWithTheDefaults) {
  pp::core::MeshConfig config;
  for (std::size_t i = 0; i < pp::core::kPausedMeshBootstrapPeerCount; ++i) {
    config.bootstrap_peers.emplace_back(pp::core::kPausedMeshBootstrapPeers[i]);
  }
  pp::core::NormalizeMeshConfig(config);
  ASSERT_EQ(config.bootstrap_peers.size(), pp::core::kDefaultMeshBootstrapPeerCount);
  for (const std::string& peer : config.bootstrap_peers) {
    for (std::size_t i = 0; i < pp::core::kPausedMeshBootstrapPeerCount; ++i) {
      EXPECT_NE(peer, pp::core::kPausedMeshBootstrapPeers[i]);
    }
  }
}

TEST(MeshRoleTest, TheCompiledSeedsServeTheProductionNetworkOnly) {
  using pp::core::BackendEnv;
  using pp::core::BuildKind;
  EXPECT_TRUE(pp::core::CompiledMeshSeedsServe(BackendEnv::Prod, BuildKind::Store));
  EXPECT_TRUE(pp::core::CompiledMeshSeedsServe(BackendEnv::Custom, BuildKind::Store));
  EXPECT_FALSE(pp::core::CompiledMeshSeedsServe(BackendEnv::Custom, BuildKind::Tester));
  EXPECT_FALSE(pp::core::CompiledMeshSeedsServe(BackendEnv::Dev, BuildKind::Store));
  EXPECT_FALSE(pp::core::CompiledMeshSeedsServe(BackendEnv::Staging, BuildKind::Tester));
}

// A dev backend has no compiled seeds: its own mesh node list gives them.
TEST(MeshRoleTest, NormalizeLeavesADevBackendWithoutCompiledSeeds) {
  pp::core::MeshConfig config;
  config.bootstrap_peers.clear();
  pp::core::NormalizeMeshConfig(config, pp::core::BackendEnv::Dev, pp::core::BuildKind::Tester);
  EXPECT_TRUE(config.bootstrap_peers.empty());
}

// A config.json written on prod, then run on dev: the compiled seeds go, a seed the user added stays.
TEST(MeshRoleTest, NormalizeDropsTheCompiledSeedsOnADevBackend) {
  pp::core::MeshConfig config;
  config.bootstrap_peers = {pp::core::kDefaultMeshBootstrapPeers[0], pp::core::kPausedMeshBootstrapPeers[0],
                            "/ip4/1.2.3.4/udp/443/adp/2/p2p/12D3KooWConfigOnly"};
  pp::core::NormalizeMeshConfig(config, pp::core::BackendEnv::Dev, pp::core::BuildKind::Store);
  ASSERT_EQ(config.bootstrap_peers.size(), 1u);
  EXPECT_EQ(config.bootstrap_peers[0], "/ip4/1.2.3.4/udp/443/adp/2/p2p/12D3KooWConfigOnly");
}

TEST(MeshRoleTest, NormalizeFillsTheCompiledSeedsForAStoreBuildsCustomBackend) {
  pp::core::MeshConfig config;
  config.bootstrap_peers.clear();
  pp::core::NormalizeMeshConfig(config, pp::core::BackendEnv::Custom, pp::core::BuildKind::Store);
  EXPECT_EQ(config.bootstrap_peers.size(), pp::core::kDefaultMeshBootstrapPeerCount);
}

TEST(MeshRoleTest, PeerIdFromMultiaddr) {
  EXPECT_EQ(pp::core::PeerIdFromMultiaddr(pp::core::kDefaultMeshBootstrapPeer),
            "QmZyhSEd95N31Az5Fvr9ZJ9Ugarzy5B1pbFfuUXtxEC9Cv");
  EXPECT_TRUE(pp::core::PeerIdFromMultiaddr("/ip4/1.2.3.4/udp/443/adp/2").empty());
}
