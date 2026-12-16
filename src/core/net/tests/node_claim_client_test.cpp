// Claiming a new node (pp-specs contracts/relay/CLAIM.md), the app's side: `claim_request`'s card read as an operator
// reads a request, `claim` signed for the node's PeerId with its refusals as outcomes, and the lost answer.

#include "core/net/NodeClaimClient.h"

#include "core/net/RegistrationSignPayload.h"
#include "core/net/certificate/RelayCertificate.h"
#include "core/net/certificate/RelayOwnership.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/TypedBlob.h"
#include "core/people/CardKeys.h"

#include "common/ValueJson.h"
#include "crypto/PeerId.h"

#include <gtest/gtest.h>

#include <deque>
#include <memory>
#include <string>
#include <vector>

namespace pp::core {
namespace {

constexpr int64_t kNowMs = 1796342400000;
const std::string kRelay = "relay:HtO2CqJvy6ZVqV-o3AqlfaXw--XK-dFS4ZqQdgzM-ak";
const std::string kSecret = "q3Vb0xM2cYp8N4dKe7TgWA";

struct Key {
  MlDsaKeyPair pair;
  ByteVector typed;

  static Key Of(const uint8_t seed) {
    Key key;
    key.pair = MlDsa::GenerateKeyPairFromSeed(ByteVector(pp::crypto::kMlDsa65SeedBytes, seed)).value();
    key.typed = TypedSigningPublicKey(key.pair.public_key).value();
    return key;
  }
  std::string PeerId() const { return pp::crypto::PeerIdFromMlDsaPublicKey(pair.public_key).value(); }
};

const Key& NodeTransport() {
  static const Key key = Key::Of(0x61);
  return key;
}
const Key& NodeSigning() {
  static const Key key = Key::Of(0x62);
  return key;
}
const Key& Account() {
  static const Key key = Key::Of(0x63);
  return key;
}

class ScriptedTransport : public IRelayTransport {
public:
  struct Sent {
    std::string op;
    Object body;
  };
  Roe<RelayAnswer> Call(const std::string_view op, const Object& body) override {
    sent.push_back({std::string(op), body});
    if (answers.empty()) {
      return Error("no answer scripted");
    }
    auto next = answers.front();
    answers.pop_front();
    return next;
  }
  std::vector<Sent> sent;
  std::deque<Roe<RelayAnswer>> answers;
};

/** The node's request card, as `pp-node operator request` writes it, with `host` edited first. */
std::string RequestCardB64(const std::function<void(CardRelayHost&)>& edit = nullptr) {
  CardRelayHost host{.peer_id = NodeTransport().PeerId(),
                     .transport_key = NodeTransport().typed,
                     .signing_key = NodeSigning().typed,
                     .bindings = {"amp"},
                     .issued_at = kNowMs};
  if (edit) {
    edit(host);
  }
  const auto secret = NodeSigning().pair.secret_key;
  const CardRelayHost signed_host =
      SignCardRelayHost("home node", host, [&](const ByteVector& bytes) { return MlDsa::Sign(secret, bytes); }).value();
  const std::string file = CardFileJson(Card{.name = "home node", .entries = {signed_host}}).value();
  return Base64Encode(ByteVector(file.begin(), file.end()));
}

RelayAnswer Answer(const long status, const std::string& body) {
  return RelayAnswer{.status = status, .body = body};
}

NodeClaim TheClaim() {
  return NodeClaim{.account_id = AccountIdFromMlDsaPublicKey(Account().pair.public_key).value(),
                   .public_key_b64 = Base64Encode(Account().typed),
                   .secret = kSecret,
                   .certificate_b64 = Base64Encode(ByteVector{0x02, 0x01, 0x02})};
}

RelayAuthSigner AccountSigner() {
  return [secret = Account().pair.secret_key](const std::vector<uint8_t>& bytes) -> Roe<std::string> {
    auto signature = MlDsa::Sign(secret, ByteVector(bytes.begin(), bytes.end()));
    if (!signature) {
      return signature.error();
    }
    return Base64Encode(*signature);
  };
}

std::string LinkFor(const std::string& peer_id, const std::string& relay_id) {
  return EncodeRelayLink(NodeRelayLink{.peer_id = peer_id, .relay_id = RelayId::Parse(relay_id).value()}).value();
}

class NodeClaimClientTest : public ::testing::Test {
protected:
  std::shared_ptr<ScriptedTransport> transport_ = std::make_shared<ScriptedTransport>();
  NodeClaimClient client_{transport_, NodeTransport().PeerId()};
};

TEST_F(NodeClaimClientTest, TheRequestCardIsReadAsAnOperatorReadsARequest) {
  transport_->answers.push_back(Answer(200, R"({"card_b64":")" + RequestCardB64() + R"("})"));
  const auto request = client_.RequestCard(kNowMs);
  ASSERT_TRUE(request) << request.error().message;
  EXPECT_EQ(request->name, "home node");
  EXPECT_EQ(request->host.peer_id, NodeTransport().PeerId());
  EXPECT_EQ(request->host.signing_key, NodeSigning().typed);
  ASSERT_EQ(transport_->sent.size(), 1u);
  EXPECT_EQ(transport_->sent[0].op, relay_op::kClaimRequest);
  EXPECT_TRUE(transport_->sent[0].body.empty()) << "body {}";
}

TEST_F(NodeClaimClientTest, ARequestCardForAnotherNodeOrNoneIsRefused) {
  const Key other = Key::Of(0x64);
  transport_->answers.push_back(Answer(200, R"({"card_b64":")" + RequestCardB64([&](CardRelayHost& host) {
                                              host.peer_id = other.PeerId();
                                              host.transport_key = other.typed;
                                            }) + R"("})"));
  EXPECT_FALSE(client_.RequestCard(kNowMs)) << "the card names a PeerId the Amp session did not prove";
  transport_->answers.push_back(Answer(200, "{}"));
  EXPECT_FALSE(client_.RequestCard(kNowMs)) << "no card";
  transport_->answers.push_back(Answer(200, R"({"card_b64":"bm90IGEgY2FyZA=="})"));
  EXPECT_FALSE(client_.RequestCard(kNowMs)) << "not a card";
  transport_->answers.push_back(Answer(409, R"({"error":"claimed","code":"already_claimed"})"));
  EXPECT_FALSE(client_.RequestCard(kNowMs));
}

TEST_F(NodeClaimClientTest, TheClaimIsSignedForTheNodeAndAnswersItsLink) {
  transport_->answers.push_back(
      Answer(200, R"({"relay_id":")" + kRelay + R"(","link":")" + LinkFor(NodeTransport().PeerId(), kRelay) + R"("})"));
  const NodeClaim claim = TheClaim();
  const auto result = client_.Claim(claim, AccountSigner(), kNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome, NodeClaimOutcome::kClaimed);
  EXPECT_EQ(result->link.peer_id, NodeTransport().PeerId());
  EXPECT_EQ(result->link.relay_id.ToString(), kRelay);

  ASSERT_EQ(transport_->sent.size(), 1u);
  EXPECT_EQ(transport_->sent[0].op, relay_op::kClaim);
  const Object& body = transport_->sent[0].body;
  EXPECT_EQ(body.getString("account_id"), claim.account_id);
  EXPECT_EQ(body.getString("public_key_b64"), claim.public_key_b64);
  EXPECT_EQ(body.getString("secret"), kSecret);
  EXPECT_EQ(body.getString("certificate_b64"), claim.certificate_b64);
  EXPECT_EQ(body.getString("audience"), NodeTransport().PeerId());
  EXPECT_EQ(body.getIf<int64_t>("timestamp"), kNowMs);

  // The node's check: the signature by public_key_b64 over the claim's bytes.
  const ByteVector bytes = BuildRelayClaimSignBytes(NodeTransport().PeerId(), claim.account_id, claim.public_key_b64,
                                                    kSecret, claim.certificate_b64, kNowMs);
  ASSERT_FALSE(bytes.empty());
  const TypedRead key = ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, claim.public_key_b64, "key");
  const TypedRead signature =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, body.getString("signature").value_or(""), "signature");
  EXPECT_TRUE(VerifyTyped(key, bytes, signature));
}

TEST_F(NodeClaimClientTest, EachRefusalIsItsOutcome) {
  transport_->answers.push_back(Answer(409, R"({"error":"x","code":"already_claimed"})"));
  transport_->answers.push_back(Answer(403, R"({"error":"x","code":"invalid_claim_secret"})"));
  transport_->answers.push_back(Answer(400, R"({"error":"x","code":"invalid_claim_certificate"})"));
  transport_->answers.push_back(Answer(503, R"({"error":"x","code":"busy","retry_after_s":30})"));
  const std::vector<NodeClaimOutcome> expected = {NodeClaimOutcome::kAlreadyClaimed, NodeClaimOutcome::kInvalidSecret,
                                                  NodeClaimOutcome::kInvalidCertificate, NodeClaimOutcome::kBusy};
  for (const NodeClaimOutcome outcome : expected) {
    const auto result = client_.Claim(TheClaim(), AccountSigner(), kNowMs);
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome, outcome);
  }
  transport_->answers.push_back(Answer(503, R"({"error":"x","code":"busy","retry_after_s":30})"));
  EXPECT_EQ(client_.Claim(TheClaim(), AccountSigner(), kNowMs)->retry_after_s, 30);

  transport_->answers.push_back(Answer(401, R"({"error":"x","code":"wrong_audience"})"));
  EXPECT_FALSE(client_.Claim(TheClaim(), AccountSigner(), kNowMs)) << "the usual refusals stay errors";
  EXPECT_FALSE(client_.Claim(TheClaim(), AccountSigner(), kNowMs)) << "no answer";
}

TEST_F(NodeClaimClientTest, AnAnswerNamingAnotherNodeOrRelayIsRefused) {
  const std::string other_relay = "relay:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  transport_->answers.push_back(
      Answer(200, R"({"relay_id":")" + kRelay + R"(","link":")" + LinkFor(Key::Of(0x65).PeerId(), kRelay) + R"("})"));
  EXPECT_FALSE(client_.Claim(TheClaim(), AccountSigner(), kNowMs)) << "another node's link";
  transport_->answers.push_back(Answer(
      200, R"({"relay_id":")" + kRelay + R"(","link":")" + LinkFor(NodeTransport().PeerId(), other_relay) + R"("})"));
  EXPECT_FALSE(client_.Claim(TheClaim(), AccountSigner(), kNowMs)) << "a link to another relay id";
  transport_->answers.push_back(Answer(200, R"({"relay_id":")" + kRelay + R"("})"));
  EXPECT_FALSE(client_.Claim(TheClaim(), AccountSigner(), kNowMs)) << "no link";
}

TEST_F(NodeClaimClientTest, ALostAnswerIsFoundByTheNodesIdentity) {
  const NodeClaimCode code{.peer_id = NodeTransport().PeerId(),
                           .secret = kSecret,
                           .addrs = {"/ip4/192.168.1.20/udp/18517/adp/2/p2p/" + NodeTransport().PeerId()},
                           .relays = {Key::Of(0x66).PeerId()}};
  const RelayId relay_id = RelayId::Parse(kRelay).value();
  const std::string ours = TheClaim().certificate_b64;
  transport_->answers.push_back(
      Answer(200, R"({"schema_version":2,"relay_id":")" + kRelay + R"(","certificate_b64":")" + ours + R"("})"));
  const auto took = client_.ClaimTook(code, relay_id, ours);
  ASSERT_TRUE(took) << took.error().message;
  ASSERT_TRUE(took->has_value()) << "the certificate the app sent: the claim took";
  EXPECT_EQ(**took, NodeClaimLink(code, relay_id));
  EXPECT_EQ(transport_->sent.back().op, relay_op::kRelayIdentity);

  transport_->answers.push_back(Answer(200, R"({"schema_version":2,"relay_id":")" + kRelay +
                                                R"(","certificate_b64":")" + Base64Encode(ByteVector{9, 9}) + R"("})"));
  const auto other = client_.ClaimTook(code, relay_id, ours);
  ASSERT_TRUE(other);
  EXPECT_FALSE(other->has_value()) << "another certificate: another account claimed it first";
}

/** The app's one-key operator set and the certificate it signs for the node: version 2, Amp, naming `owner`. */
struct OwnOperatorSet {
  Key operator_key = Key::Of(0x67);
  OperatorSet set = MakeOperatorSet(1, {operator_key.typed}).value();

  RelayId Id() const { return set.Id(); }
  std::string CertificateB64(const std::string& owner, const Key& transport, const uint64_t sequence = 1) const {
    RelayCertificateBody body;
    body.version = kRelayCertificateVersion2;
    body.founding = set;
    body.sequence = sequence;
    body.issued_at = kNowMs;
    body.transport_key = transport.typed;
    body.signing_key = NodeSigning().typed;
    body.bindings = kRelayBindingAmp;
    body.ext = WithRelayOwner({}, owner).value();
    return Base64Encode(
        SignRelayCertificate(body, {OperatorSigner{.signer_index = 0, .secret_key = operator_key.pair.secret_key}})
            .value());
  }
};

RelayAnswer IdentityAnswer(const RelayId& relay_id, const std::string& certificate_b64) {
  return Answer(200, R"({"schema_version":2,"relay_id":")" + relay_id.ToString() + R"(","certificate_b64":")" +
                         certificate_b64 + R"("})");
}

TEST_F(NodeClaimClientTest, ALostAnswerIsOursWhenTheNodesCertificateNamesUsAsOwner) {
  const OwnOperatorSet ours;
  const std::string account = TheClaim().account_id;
  const NodeClaimCode code{.peer_id = NodeTransport().PeerId(), .secret = kSecret, .addrs = {}, .relays = {}};
  // The app restarted after the lost answer: the certificate the node holds is not the one it holds now (sequence 2
  // signed again), and the claim is still its own.
  transport_->answers.push_back(IdentityAnswer(ours.Id(), ours.CertificateB64(account, NodeTransport(), 2)));
  const auto took = client_.ClaimedBy(code, ours.Id(), account, kNowMs);
  ASSERT_TRUE(took) << took.error().message;
  ASSERT_TRUE(took->has_value());
  EXPECT_EQ(**took, NodeClaimLink(code, ours.Id()));
  EXPECT_EQ(transport_->sent.back().op, relay_op::kRelayIdentity);
}

TEST_F(NodeClaimClientTest, ALostAnswerIsAnothersWhenTheRelayIdOrOwnerDiffers) {
  const OwnOperatorSet ours;
  const OwnOperatorSet theirs{.operator_key = Key::Of(0x68), .set = MakeOperatorSet(1, {Key::Of(0x68).typed}).value()};
  const std::string account = TheClaim().account_id;
  const NodeClaimCode code{.peer_id = NodeTransport().PeerId(), .secret = kSecret, .addrs = {}, .relays = {}};

  transport_->answers.push_back(IdentityAnswer(theirs.Id(), theirs.CertificateB64(account, NodeTransport())));
  auto took = client_.ClaimedBy(code, ours.Id(), account, kNowMs);
  ASSERT_TRUE(took);
  EXPECT_FALSE(took->has_value()) << "another operator set's relay";

  transport_->answers.push_back(IdentityAnswer(
      ours.Id(), ours.CertificateB64("account:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", NodeTransport())));
  took = client_.ClaimedBy(code, ours.Id(), account, kNowMs);
  ASSERT_TRUE(took);
  EXPECT_FALSE(took->has_value()) << "another owner";

  transport_->answers.push_back(IdentityAnswer(ours.Id(), ours.CertificateB64(account, Key::Of(0x69))));
  took = client_.ClaimedBy(code, ours.Id(), account, kNowMs);
  ASSERT_TRUE(took);
  EXPECT_FALSE(took->has_value()) << "a certificate for another node";
}

TEST_F(NodeClaimClientTest, ACertificateThatDoesNotVerifyIsAnError) {
  const OwnOperatorSet ours;
  const OwnOperatorSet theirs{.operator_key = Key::Of(0x68), .set = MakeOperatorSet(1, {Key::Of(0x68).typed}).value()};
  const std::string account = TheClaim().account_id;
  const NodeClaimCode code{.peer_id = NodeTransport().PeerId(), .secret = kSecret, .addrs = {}, .relays = {}};
  transport_->answers.push_back(IdentityAnswer(ours.Id(), theirs.CertificateB64(account, NodeTransport())));
  EXPECT_FALSE(client_.ClaimedBy(code, ours.Id(), account, kNowMs)) << "our relay id, another set's certificate";
  EXPECT_FALSE(client_.ClaimedBy(code, ours.Id(), account, kNowMs)) << "no answer";
}

} // namespace
} // namespace pp::core
