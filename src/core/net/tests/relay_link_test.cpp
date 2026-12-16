// The node relay link (pp-specs contracts/relay/LINK.md): `pp-relay-v1:` and base64url JSON {peer_id, relay_id,
// relays, addrs}, found inside any text, unknown keys ignored; and the node's claim code (CLAIM.md), read and written
// as a link is. Their vectors: relay_link_vectors_test.cpp.

// RelayOrigins.h first: its `RelayLink(base_url, relay_id)` (an https relay's link) and this header's type must both
// be usable in one file (a type of that name was hidden by the function in an app's build, 2026-12-03).
#include "core/net/certificate/RelayOrigins.h"
#include "core/net/RelayLink.h"
#include "core/net/NodeClaimCode.h"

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

const std::vector<std::string> kRelays = {
    "QmXsqpSGJBw3c6nzQT4oiftb7ucmEr93tfi3QsjRLPDzjR", "QmUBEvo8jpbUmBmHoohRWos7oCbfjuvMiRUamViEsyBU57",
    "QmShU9imVAwranYipSPry9aZBT6QXQ6pCw8A3fYg4uzeSX", "QmQi7J6XJGvkhuqdsA1ZBWdKMhLVcq1iJkXANe1uao2Uuo"};

std::string LongestAddr(const char c) {
  return "/dns4/" + std::string(63, c) + "." + std::string(63, c) + "." + std::string(49, c) +
         ".example/udp/443/adp/2/p2p/" + kPeer;
}

/** LINK.md § The largest link, as written there. */
const std::string kLargestJson = R"({"peer_id":")" + kPeer + R"(","relay_id":")" + kRelay + R"(","relays":[")" +
                                 kRelays[0] + R"(",")" + kRelays[1] + R"(",")" + kRelays[2] + R"(",")" + kRelays[3] +
                                 R"("],"addrs":[")" + LongestAddr('a') + R"(",")" + LongestAddr('b') + R"(",")" +
                                 LongestAddr('c') + R"(",")" + LongestAddr('d') + R"("]})";

TEST(RelayLinkTest, TheLargestLinkIsWrittenAndReadWhole) {
  EXPECT_EQ(LongestAddr('a').size(), kMaxRelayLinkAddrBytes);
  EXPECT_EQ(kLargestJson.size(), 1376u) << "LINK.md: 1376 JSON bytes, within 1536";
  const NodeRelayLink largest{.peer_id = kPeer,
                              .relay_id = RelayId::Parse(kRelay).value(),
                              .addrs = {LongestAddr('a'), LongestAddr('b'), LongestAddr('c'), LongestAddr('d')},
                              .relays = kRelays};
  EXPECT_EQ(EncodeRelayLink(largest).value(), LinkOf(kLargestJson)) << "relays before addrs, nothing dropped";
  const auto read = FindRelayLink(LinkOf(kLargestJson));
  ASSERT_TRUE(read) << read.error().message;
  EXPECT_EQ(*read, largest);
}

TEST(RelayLinkTest, TheLargestLinksTextIsLinkMds) {
  /** LINK.md § The largest link's text, as written there. */
  const std::string spec_text =
      "pp-relay-v1:eyJwZWVyX2lkIjoiUW1aSzV6TU1LZXRkQzYxVlhSbWRuUnhuVmhiZmplclBnQ2J5bzFhWmlveXVVNyIsInJlbGF5X2lkIjoicmVs"
      "YXk6SHRPMkNxSnZ5NlpWcVYtbzNBcWxmYVh3LS1YSy1kRlM0WnFRZGd6TS1hayIsInJlbGF5cyI6WyJRbVhzcXBTR0pCdzNjNm56UVQ0b2lmdGI3"
      "dWNtRXI5M3RmaTNRc2pSTFBEempSIiwiUW1VQkV2bzhqcGJVbUJtSG9vaFJXb3M3b0NiZmp1dk1pUlVhbVZpRXN5QlU1NyIsIlFtU2hVOWltVkF3"
      "cmFuWWlwU1ByeTlhWkJUNlFYUTZwQ3c4QTNmWWc0dXplU1giLCJRbVFpN0o2WEpHdmtodXFkc0ExWkJXZEtNaExWY3ExaUprWEFOZTF1YW8yVXVv"
      "Il0sImFkZHJzIjpbIi9kbnM0L2FhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYS5h"
      "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWEuYWFhYWFhYWFhYWFhYWFhYWFhYWFh"
      "YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYS5leGFtcGxlL3VkcC80NDMvYWRwLzIvcDJwL1FtWks1ek1NS2V0ZEM2MVZYUm1kblJ4blZoYmZq"
      "ZXJQZ0NieW8xYVppb3l1VTciLCIvZG5zNC9iYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJi"
      "YmJiYmIuYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiLmJiYmJiYmJiYmJiYmJi"
      "YmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmJiYmIuZXhhbXBsZS91ZHAvNDQzL2FkcC8yL3AycC9RbVpLNXpNTUtldGRDNjFWWFJtZG5S"
      "eG5WaGJmamVyUGdDYnlvMWFaaW95dVU3IiwiL2RuczQvY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2Nj"
      "Y2NjY2NjY2NjY2NjLmNjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjYy5jY2NjY2Nj"
      "Y2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjLmV4YW1wbGUvdWRwLzQ0My9hZHAvMi9wMnAvUW1aSzV6TU1LZXRkQzYx"
      "VlhSbWRuUnhuVmhiZmplclBnQ2J5bzFhWmlveXVVNyIsIi9kbnM0L2RkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRk"
      "ZGRkZGRkZGRkZGRkZGRkZGRkZC5kZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGQu"
      "ZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZGRkZC5leGFtcGxlL3VkcC80NDMvYWRwLzIvcDJwL1FtWks1ek1N"
      "S2V0ZEM2MVZYUm1kblJ4blZoYmZqZXJQZ0NieW8xYVppb3l1VTciXX0";
  EXPECT_EQ(LinkOf(kLargestJson), spec_text);
}

TEST(RelayLinkTest, TheQrFormCarriesTwoRelaysAndTwoAddresses) {
  const NodeRelayLink largest{.peer_id = kPeer,
                              .relay_id = RelayId::Parse(kRelay).value(),
                              .addrs = {LongestAddr('a'), LongestAddr('b'), LongestAddr('c'), LongestAddr('d')},
                              .relays = kRelays};
  const auto read = FindRelayLink(EncodeRelayLink(largest, RelayLinkForm::kQr).value());
  ASSERT_TRUE(read);
  EXPECT_EQ(read->relays, std::vector<std::string>(kRelays.begin(), kRelays.begin() + 2));
  EXPECT_EQ(read->addrs, std::vector<std::string>({LongestAddr('a'), LongestAddr('b')}));
}

TEST(RelayLinkTest, RelaysThatAreNotPeerIdsOrRepeatsAreDropped) {
  EXPECT_EQ(RelayLinkRelays(kPeer, {"QmNotAPeerId", kPeer, kRelays[0], kRelays[0], kRelays[1], kRelays[2], "",
                                    kRelays[3], "QmXsqpSGJBw3c6nzQT4oiftb7ucmEr93tfi3QsjRLPDzjS"}),
            kRelays)
      << "not a PeerId, the node itself, a repeat dropped; the fifth on dropped";
}

TEST(RelayLinkTest, RelaysComeFirstAndAddressesOnlyWhileTheLinkFits) {
  // A PeerId that is not one (a link does not check its form), long enough that 4 addresses of 256 bytes overflow.
  const std::string long_peer = "Qm" + std::string(215, 'z');
  NodeRelayLink link{.peer_id = long_peer, .relay_id = RelayId::Parse(kRelay).value(), .addrs = {}, .relays = kRelays};
  for (const char c : {'a', 'b', 'c', 'd'}) {
    link.addrs.push_back("/dns4/" + std::string(6, c) + ".example/udp/443/adp/2/p2p/" + long_peer);
  }
  const auto text = EncodeRelayLink(link);
  ASSERT_TRUE(text) << text.error().message;
  const auto json = Base64UrlDecode(text->substr(std::string(kRelayLinkPrefix).size())).value();
  ASSERT_EQ(link.addrs.front().size(), kMaxRelayLinkAddrBytes) << "each address at its maximum";
  EXPECT_LE(json.size(), kMaxRelayLinkJsonBytes);
  const auto read = FindRelayLink(*text);
  ASSERT_TRUE(read);
  EXPECT_EQ(read->relays, kRelays);
  EXPECT_EQ(read->addrs, std::vector<std::string>(link.addrs.begin(), link.addrs.begin() + 3)) << "the fourth left out";
}

const std::string kSecret = "q3Vb0xM2cYp8N4dKe7TgWA";
/** CLAIM.md § Example. */
const std::string kClaimJson = R"({"peer_id":")" + kPeer + R"(","secret":")" + kSecret +
                               R"(","addrs":["/ip4/192.168.1.20/udp/18517/adp/2/p2p/)" + kPeer + R"("]})";

std::string ClaimOf(const std::string& json) {
  return std::string(kNodeClaimPrefix) + Base64UrlEncode(ByteVector(json.begin(), json.end()));
}

TEST(NodeClaimCodeTest, TheSpecsExampleReadsAndIsWrittenBack) {
  const auto code = FindNodeClaimCode("Scan or paste: " + ClaimOf(kClaimJson));
  ASSERT_TRUE(code) << code.error().message;
  EXPECT_EQ(code->peer_id, kPeer);
  EXPECT_EQ(code->secret, kSecret);
  EXPECT_EQ(code->addrs, std::vector<std::string>{"/ip4/192.168.1.20/udp/18517/adp/2/p2p/" + kPeer});
  EXPECT_TRUE(code->relays.empty());
  EXPECT_EQ(EncodeNodeClaimCode(*code).value(), ClaimOf(kClaimJson));
}

TEST(NodeClaimCodeTest, ACodeWithoutASecretOf16BytesIsRefused) {
  const std::string head = R"({"peer_id":")" + kPeer + R"(")";
  EXPECT_FALSE(FindNodeClaimCode(ClaimOf(head + "}")));
  EXPECT_FALSE(FindNodeClaimCode(ClaimOf(head + R"(,"secret":")" + Base64UrlEncode(ByteVector(15, 1)) + R"("})")));
  EXPECT_FALSE(FindNodeClaimCode(ClaimOf(head + R"(,"secret":")" + kSecret + R"(=="})"))) << "padded";
  EXPECT_FALSE(FindNodeClaimCode(ClaimOf(R"({"secret":")" + kSecret + R"("})"))) << "no PeerId";
  EXPECT_FALSE(FindNodeClaimCode(kSpecExample)) << "a link is not a claim code";
  EXPECT_FALSE(FindRelayLink(ClaimOf(kClaimJson))) << "nor a claim code a link";
  EXPECT_FALSE(EncodeNodeClaimCode(NodeClaimCode{.peer_id = kPeer, .secret = "short"}));
}

TEST(NodeClaimCodeTest, ANewSecretIs16RandomBytes) {
  const std::string one = NewNodeClaimSecret();
  EXPECT_EQ(one.size(), 22u);
  EXPECT_TRUE(IsNodeClaimSecret(one));
  EXPECT_NE(one, NewNodeClaimSecret());
}

TEST(NodeClaimCodeTest, TheLinkAfterALostAnswerIsTheCodesWithTheRelayId) {
  const NodeClaimCode code{.peer_id = kPeer, .secret = kSecret, .addrs = {kAddr}, .relays = {kRelays[0]}};
  const NodeRelayLink link = NodeClaimLink(code, RelayId::Parse(kRelay).value());
  EXPECT_EQ(FindRelayLink(EncodeRelayLink(link).value()).value(), link);
  EXPECT_EQ(link.relays, code.relays);
}

} // namespace
} // namespace pp::core
