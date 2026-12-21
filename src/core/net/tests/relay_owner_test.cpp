// The owner's view of its relay, the client's side (pp-specs contracts/relay/OWNER_STATUS.md): the two calls signed
// for the relay, their answers read as data, and the refusals typed.

#include "core/net/RelayOwner.h"

#include "core/net/RegistrationSignPayload.h"
#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <deque>
#include <memory>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using pp::common::DumpJson;
using pp::common::TryParseObject;
using test::kReceiptNowMs;
using test::World;

const std::string kPeer = "12D3KooWOwnerRelayAudience";

class ScriptedTransport : public IRelayTransport {
public:
  Roe<RelayAnswer> Call(const std::string_view op, const Object& body) override {
    ops.emplace_back(op);
    bodies.push_back(body);
    if (answers.empty()) {
      return Error("no answer scripted");
    }
    auto next = answers.front();
    answers.pop_front();
    return next;
  }
  std::vector<std::string> ops;
  std::vector<Object> bodies;
  std::deque<RelayAnswer> answers;
};

struct Fixture {
  std::shared_ptr<ScriptedTransport> transport = std::make_shared<ScriptedTransport>();
  std::shared_ptr<FixedRelayAudience> audience = std::make_shared<FixedRelayAudience>(kPeer);
  RelayOwnerClient client{transport, audience, World().provider.account_id, World().provider.Signer()};
  void Answer(const long status, const std::string& body) { transport->answers.push_back({status, body}); }
};

bool SignedOver(const Object& body, const ByteVector& bytes) {
  const TypedRead key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, World().provider.typed_key_b64, "key");
  const TypedRead signature =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, body.getString("signature").value_or(""), "signature");
  return static_cast<bool>(VerifyTyped(key, bytes, signature));
}

Object Parsed(const std::string& text) {
  auto object = TryParseObject(text);
  EXPECT_TRUE(object.has_value()) << text;
  return object.value_or(Object{});
}

/** The contract's example answer. */
const std::string kStatusExample = R"({ "schema_version": 1, "checked_at": 1796169600000,
  "version": "11.4.0", "started_at": 1796083200000, "update_due": false,
  "reach": { "answer": "direct", "path": "mapped", "basis": "probed", "mapping": "upnp",
             "evidence_at": 1796169540000 },
  "in_use": { "accounts": 4, "messages_held": 12, "calls_now": 0, "calls_today": 3,
              "relayed_bytes_today": 52428800 },
  "store": { "on": true, "full": false, "blobs": 31, "bytes": 734003200, "budget_bytes": 8589934592 } })";

TEST(RelayOwnerTest, TheStatusCallIsSignedForTheRelayAndItsAnswerReads) {
  Fixture f;
  f.Answer(200, kStatusExample);
  const auto status = f.client.Status(kReceiptNowMs);
  ASSERT_TRUE(status) << status.error().message;
  EXPECT_EQ(status->checked_at, 1796169600000);
  EXPECT_EQ(status->version, "11.4.0");
  EXPECT_EQ(status->started_at, 1796083200000);
  EXPECT_EQ(status->update_due, false);
  EXPECT_FALSE(status->ends_at);
  ASSERT_TRUE(status->reach);
  EXPECT_EQ(status->reach->answer, RelayReachAnswer::kDirect);
  EXPECT_EQ(status->reach->path, RelayReachPath::kMapped);
  EXPECT_FALSE(status->reach->reason);
  EXPECT_EQ(status->reach->basis, RelayReachBasis::kProbed);
  EXPECT_EQ(status->reach->mapping, RelayReachMapping::kUpnp);
  EXPECT_EQ(status->reach->evidence_at, 1796169540000);
  ASSERT_TRUE(status->in_use);
  EXPECT_EQ(status->in_use->accounts, 4u);
  EXPECT_EQ(status->in_use->calls_now, 0u) << "a zero the relay sent is a zero, not absent";
  EXPECT_EQ(status->in_use->relayed_bytes_today, 52428800u);
  ASSERT_TRUE(status->store);
  EXPECT_EQ(status->store->on, true);
  EXPECT_EQ(status->store->budget_bytes, 8589934592u);

  EXPECT_EQ(f.transport->ops.at(0), "owner-status");
  const Object& body = f.transport->bodies.at(0);
  EXPECT_EQ(body.getString("account_id"), World().provider.account_id);
  EXPECT_EQ(body.getString("audience"), kPeer);
  EXPECT_EQ(body.getIf<int64_t>("timestamp"), kReceiptNowMs);
  EXPECT_TRUE(SignedOver(body, BuildRelayOwnerStatusSignBytes(kPeer, World().provider.account_id, kReceiptNowMs)));

  EXPECT_EQ(RelayOwnerStatusFromJson(RelayOwnerStatusToJson(*status)).value(), *status);
  EXPECT_EQ(RelayOwnerStatusToJson(*status), Parsed(kStatusExample)) << "written as the contract shows it";
}

TEST(RelayOwnerTest, AStatusReadsWhatItCanAndLeavesOutWhatIsAbsent) {
  const auto bare = RelayOwnerStatusFromJson(Parsed(R"({"schema_version":1,"checked_at":5})"));
  ASSERT_TRUE(bare) << bare.error().message;
  EXPECT_EQ(*bare, RelayOwnerStatus{.checked_at = 5});
  EXPECT_EQ(RelayOwnerStatusToJson(*bare), Parsed(R"({"schema_version":1,"checked_at":5})"));

  const auto unknown = RelayOwnerStatusFromJson(Parsed(R"({"schema_version":1,"checked_at":5,"later_key":[1],
      "reach":{"answer":"by_pigeon","path":"tunnelled","reason":"solar_flare","basis":"guessed","mapping":"magic"},
      "store":{"on":true,"blobs":-1}})"));
  ASSERT_TRUE(unknown) << unknown.error().message;
  ASSERT_TRUE(unknown->reach);
  EXPECT_EQ(unknown->reach->answer, RelayReachAnswer::kNotKnown);
  EXPECT_EQ(unknown->reach->path, RelayReachPath::kUnknown);
  EXPECT_EQ(unknown->reach->reason, RelayReachReason::kNotKnown);
  EXPECT_EQ(unknown->reach->basis, RelayReachBasis::kNotKnown);
  EXPECT_EQ(unknown->reach->mapping, RelayReachMapping::kNotKnown);
  ASSERT_TRUE(unknown->store);
  EXPECT_FALSE(unknown->store->blobs) << "a count that is not a count is not known";

  EXPECT_FALSE(RelayOwnerStatusFromJson(Parsed(R"({"schema_version":1})"))) << "checked_at is required";
  EXPECT_FALSE(RelayOwnerStatusFromJson(Parsed(R"({"checked_at":5})"))) << "schema_version is required";
  const auto newer = RelayOwnerStatusFromJson(Parsed(R"({"schema_version":2,"checked_at":5})"));
  ASSERT_FALSE(newer);
  EXPECT_TRUE(AppError::IsNewerFormat(newer.error()));
}

TEST(RelayOwnerTest, TheMembersCallPagesByAfterAndReadsEachMember) {
  Fixture f;
  const std::string member = World().account.account_id;
  const std::string other = World().other.account_id;
  f.Answer(200, R"({"schema_version":1,"checked_at":7,"members":[
      {"account_id":")" +
                    World().provider.account_id +
                    R"(","standing":"owner","registered_at":1,"expires_at":2},
      {"account_id":")" +
                    member +
                    R"(","standing":"member","registered_at":3,"expires_at":4,
       "payment":{"state":"none","paid_until":4}},
      {"standing":"member"},
      "not an object"],
    "next_after":")" +
                    member + R"("})");
  f.Answer(200, R"({"schema_version":1,"checked_at":8,"members":[
      {"account_id":")" +
                    other + R"(","standing":"revoked","revoked_why":"previous_owner","registered_at":5,
       "expires_at":6,"later_key":true}]})");

  const auto first = f.client.Members("", kReceiptNowMs);
  ASSERT_TRUE(first) << first.error().message;
  EXPECT_EQ(first->checked_at, 7);
  ASSERT_EQ(first->members.size(), 2u) << "a row without an account_id is left out";
  EXPECT_EQ(first->members[0].standing, RelayMemberStanding::kOwner);
  EXPECT_FALSE(first->members[0].payment);
  EXPECT_EQ(first->members[1].account_id, member);
  ASSERT_TRUE(first->members[1].payment);
  EXPECT_EQ(first->members[1].payment->state, RelayPayState::kNone) << "no quote: state none and its paid_until";
  EXPECT_EQ(first->members[1].payment->paid_until, 4);
  EXPECT_EQ(first->next_after, member);

  const auto later = f.client.Members(first->next_after, kReceiptNowMs + 1);
  ASSERT_TRUE(later) << later.error().message;
  ASSERT_EQ(later->members.size(), 1u);
  EXPECT_EQ(later->members[0].standing, RelayMemberStanding::kRevoked);
  EXPECT_EQ(later->members[0].revoked_why, RelayRevokedWhy::kPreviousOwner);
  EXPECT_TRUE(later->next_after.empty()) << "absent on the last page";

  ASSERT_EQ(f.transport->ops, (std::vector<std::string>{"owner-members", "owner-members"}));
  for (size_t k = 0; k < 2; ++k) {
    const Object& body = f.transport->bodies.at(k);
    const std::string after = k == 0 ? "" : member;
    EXPECT_EQ(body.getString("account_id"), World().provider.account_id);
    EXPECT_EQ(body.getString("after"), after);
    EXPECT_TRUE(SignedOver(body, BuildRelayOwnerMembersSignBytes(kPeer, World().provider.account_id, after,
                                                                 kReceiptNowMs + static_cast<int64_t>(k))));
  }

  EXPECT_EQ(RelayOwnerMembersPageFromJson(RelayOwnerMembersPageToJson(*first)).value(), *first);
  EXPECT_EQ(RelayOwnerMembersPageFromJson(RelayOwnerMembersPageToJson(*later)).value(), *later);
  const Object written = RelayOwnerMembersPageToJson(*first);
  const Object& payment = *asObject(written.getArray("members")->elements.at(1));
  EXPECT_FALSE(payment.getObject("payment")->contains("schema_version")) << "payment is written as the contract says";
  EXPECT_FALSE(payment.getObject("payment")->contains("membership"));

  const auto unknown = RelayOwnerMembersPageFromJson(
      Parsed(R"({"schema_version":1,"checked_at":1,"members":[{"account_id":"a","standing":"guest"}]})"));
  ASSERT_TRUE(unknown);
  EXPECT_EQ(unknown->members.at(0).standing, RelayMemberStanding::kNotKnown);
  const auto malformed = RelayOwnerMembersPageFromJson(Parsed(
      R"({"schema_version":1,"checked_at":1,"members":[{"account_id":"a","payment":{"state":"credited","paid_until":4}}]})"));
  ASSERT_TRUE(malformed);
  EXPECT_FALSE(malformed->members.at(0).payment) << "a payment that does not read is left out, the member kept";
  const auto newer = RelayOwnerMembersPageFromJson(Parsed(R"({"schema_version":2,"checked_at":1})"));
  ASSERT_FALSE(newer);
  EXPECT_TRUE(AppError::IsNewerFormat(newer.error()));
}

TEST(RelayOwnerTest, TheRefusalsAreTyped) {
  Fixture f;
  f.Answer(403, R"({"error":"x","code":"owner_only"})");
  f.Answer(403, R"({"error":"x","code":"owner_only"})");
  f.Answer(400, R"({"error":"x","code":"relay_upgrade_required"})");
  f.Answer(500, R"({"error":"x"})");
  f.Answer(200, "not json");

  const auto status = f.client.Status(kReceiptNowMs);
  ASSERT_FALSE(status);
  EXPECT_TRUE(IsOwnerOnly(status.error()));
  const auto members = f.client.Members("", kReceiptNowMs);
  ASSERT_FALSE(members);
  EXPECT_TRUE(IsOwnerOnly(members.error()));

  const auto old_relay = f.client.Status(kReceiptNowMs);
  ASSERT_FALSE(old_relay);
  EXPECT_TRUE(IsRelayUpgradeRequired(old_relay.error())) << "a relay from before these calls";
  EXPECT_FALSE(IsOwnerOnly(old_relay.error()));

  const auto internal = f.client.Status(kReceiptNowMs);
  ASSERT_FALSE(internal);
  EXPECT_FALSE(IsOwnerOnly(internal.error()));
  EXPECT_FALSE(f.client.Status(kReceiptNowMs)) << "an answer that is not JSON";
  EXPECT_FALSE(f.client.Status(kReceiptNowMs)) << "no answer at all";

  RelayOwnerClient none{nullptr, f.audience, World().provider.account_id, World().provider.Signer()};
  EXPECT_FALSE(none.Status(kReceiptNowMs));
  EXPECT_FALSE(none.Members("", kReceiptNowMs));
}

TEST(RelayOwnerTest, TheNamesAreTheContractsWords) {
  EXPECT_EQ(RelayReachAnswerName(RelayReachAnswer::kPublicNode), "public_node");
  EXPECT_EQ(RelayReachAnswerName(RelayReachAnswer::kNotKnown), "not_known");
  EXPECT_EQ(RelayReachPathName(RelayReachPath::kUnknown), "unknown");
  EXPECT_EQ(RelayReachReasonName(RelayReachReason::kOutboundOnly), "outbound_only");
  EXPECT_EQ(RelayReachReasonName(RelayReachReason::kNotKnown), "") << "not known is not written";
  EXPECT_EQ(RelayReachMappingName(RelayReachMapping::kNatPmp), "nat_pmp");
  EXPECT_EQ(RelayMemberStandingName(RelayMemberStanding::kRevoked), "revoked");
  EXPECT_EQ(RelayRevokedWhyName(RelayRevokedWhy::kPreviousOwner), "previous_owner");
}

} // namespace
} // namespace pp::core
