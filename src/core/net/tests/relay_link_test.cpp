// The node relay link (pp-specs contracts/relay/LINK.md): `pp-relay-v1:` and base64url JSON {peer_id, relay_id,
// addrs}, found inside any text, unknown keys ignored.

// RelayOrigins.h first: its `RelayLink(base_url, relay_id)` (an https relay's link) and this header's type must both
// be usable in one file (a type of that name was hidden by the function in an app's build, 2026-12-03).
#include "core/net/certificate/RelayOrigins.h"
#include "core/net/RelayLink.h"

#include "core/crypto/CryptoUtil.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace pp::core {
namespace {

const std::string kPeer = "QmZK5zMMKetdC61VXRmdnRxnVhbfjerPgCbyo1aZioyuU7";
const std::string kRelay = "relay:HtO2CqJvy6ZVqV-o3AqlfaXw--XK-dFS4ZqQdgzM-ak";
const std::string kAddr = "/ip4/192.168.1.20/udp/4001/quic-v1/p2p/" + kPeer;
/** LINK.md § Example, as written there. */
const std::string kSpecExample =
    "pp-relay-v1:"
    "eyJwZWVyX2lkIjoiUW1aSzV6TU1LZXRkQzYxVlhSbWRuUnhuVmhiZmplclBnQ2J5bzFhWmlveXVVNyIsInJlbGF5X2lkIjoicmVsYXk6SHRPMkNxSn"
    "Z5NlpWcVYtbzNBcWxmYVh3LS1YSy1kRlM0WnFRZGd6TS1hayIsImFkZHJzIjpbIi9pcDQvMTkyLjE2OC4xLjIwL3VkcC80MDAxL3F1aWMtdjEvcDJw"
    "L1FtWks1ek1NS2V0ZEM2MVZYUm1kblJ4blZoYmZqZXJQZ0NieW8xYVppb3l1VTciXX0";

std::string LinkOf(const std::string& json) {
  return std::string(kRelayLinkPrefix) + Base64UrlEncode(ByteVector(json.begin(), json.end()));
}

TEST(RelayLinkTest, BothKindsOfLinkAreUsableInOneFile) {
  const NodeRelayLink node{.peer_id = kPeer, .relay_id = RelayId::Parse(kRelay).value(), .addrs = {}};
  EXPECT_TRUE(EncodeRelayLink(node));
  EXPECT_EQ(RelayLink("https://relay.example.org/api/relay", node.relay_id),
            "https://relay.example.org/api/relay#" + kRelay)
      << "the https relay's link, beside the node relay's type";
}

TEST(RelayLinkTest, TheSpecsExampleReads) {
  const auto link = FindRelayLink(kSpecExample);
  ASSERT_TRUE(link) << link.error().message;
  EXPECT_EQ(link->peer_id, kPeer);
  EXPECT_EQ(link->relay_id.ToString(), kRelay);
  EXPECT_EQ(link->addrs, std::vector<std::string>{kAddr});
  EXPECT_EQ(EncodeRelayLink(*link).value(), kSpecExample) << "written back as the spec writes it";
}

TEST(RelayLinkTest, ItIsFoundInsideAChatLine) {
  const auto link = FindRelayLink("Add my relay: " + kSpecExample + ". Thanks!");
  ASSERT_TRUE(link);
  EXPECT_EQ(link->peer_id, kPeer);
}

TEST(RelayLinkTest, UnknownKeysAreIgnoredAndHintsFollowTheRule) {
  const auto link = FindRelayLink(
      LinkOf(R"({"peer_id":")" + kPeer + R"(","relay_id":")" + kRelay +
             R"(","addrs":["/ip4/10.0.0.2/udp/4001/quic-v1","/ip4/10.0.0.3/tcp/1/p2p/QmOther"],"invite":{"x":1}})"));
  ASSERT_TRUE(link) << link.error().message;
  EXPECT_EQ(link->addrs, std::vector<std::string>{"/ip4/10.0.0.2/udp/4001/quic-v1/p2p/" + kPeer})
      << "the relay's /p2p/ added; another PeerId's address dropped";
}

TEST(RelayLinkTest, ALinkThatNamesNoRelayIsRefused) {
  EXPECT_FALSE(FindRelayLink("no link here"));
  EXPECT_FALSE(FindRelayLink(std::string(kRelayLinkPrefix) + "!!!"));
  EXPECT_FALSE(FindRelayLink(LinkOf("[1]")));
  EXPECT_FALSE(FindRelayLink(LinkOf(R"({"relay_id":")" + kRelay + R"("})"))) << "no PeerId";
  EXPECT_FALSE(FindRelayLink(LinkOf(R"({"peer_id":")" + kPeer + R"(","relay_id":"QmNotARelayId"})")));
  EXPECT_FALSE(EncodeRelayLink(NodeRelayLink{.peer_id = kPeer}));
}

TEST(RelayDialHintsTest, AtMostFourOfAtMost256Bytes) {
  std::vector<std::string> hints;
  for (int i = 0; i < 6; ++i) {
    hints.push_back("/ip4/10.0.0." + std::to_string(i) + "/udp/4001/quic-v1");
  }
  hints.insert(hints.begin(), "/dns4/" + std::string(260, 'a') + "/udp/1");
  hints.insert(hints.begin(), "");
  const auto dialled = RelayDialHints(kPeer, hints);
  ASSERT_EQ(dialled.size(), kMaxRelayLinkAddrs);
  EXPECT_EQ(dialled.front(), "/ip4/10.0.0.0/udp/4001/quic-v1/p2p/" + kPeer) << "the empty and the long one dropped";
}

} // namespace
} // namespace pp::core
