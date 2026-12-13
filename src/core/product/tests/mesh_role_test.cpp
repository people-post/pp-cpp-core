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

TEST(MeshRoleTest, PeerIdFromMultiaddr) {
  EXPECT_EQ(pp::core::PeerIdFromMultiaddr(pp::core::kDefaultMeshBootstrapPeer),
            "QmZyhSEd95N31Az5Fvr9ZJ9Ugarzy5B1pbFfuUXtxEC9Cv");
  EXPECT_TRUE(pp::core::PeerIdFromMultiaddr("/ip4/1.2.3.4/udp/443/adp/2").empty());
}
