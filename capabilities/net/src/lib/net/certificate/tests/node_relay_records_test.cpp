// A node relay's invite and offer (pp-specs contracts/relay/NODE_RELAY_RECORDS.md; node-relay NR008, NR011): their
// signed bytes, their JSON, and the checks a relay and an app run on them.

#include "lib/net/certificate/NodeRelayRecords.h"

#include "lib/net/certificate/tests/ReceiptTestKeys.h"

#include "common/ValueJson.h"
#include "foundation/crypto/SignedBytes.h"
#include "foundation/error/AppError.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <string>

namespace pbr {
namespace {

using pp::ExtArea;
using test::kReceiptDayMs;
using test::kReceiptMinuteMs;
using test::kReceiptNowMs;
using test::World;

RelayInvite Invite(const int64_t issued_at = kReceiptNowMs, const int64_t lasts = 60 * kReceiptDayMs) {
  return RelayInvite{.relay_id = World().relay_id,
                     .provider = World().provider.account_id,
                     .invitee_account_id = World().account.account_id,
                     .issued_at = issued_at,
                     .expires_at = issued_at + lasts};
}

Object SignedInvite(const RelayInvite& invite, const test::SeededKey& key = World().provider) {
  return RelayInviteToJson(SignRelayInvite(invite, key.Signer()).value());
}

/** The relay's answer: "ok", "update" (relay_upgrade_required) or "refused" (invite_required). */
std::string Admit(const Object& json, const int64_t revoked_at = 0, const int64_t now_ms = kReceiptNowMs,
                  const std::string& invitee = World().account.account_id) {
  const auto read = ReceiveRelayInvite(json, World().relay_id, World().provider.account_id, invitee,
                                       World().provider.typed_key_b64, revoked_at, now_ms);
  if (read) {
    return "ok";
  }
  return AppError::IsNewerFormat(read.error()) ? "update" : "refused";
}

RelayOffer Offer() {
  return RelayOffer{.provider = World().provider.account_id,
                    .relay_id = World().relay_id,
                    .retention_days = 7,
                    .max_records = 1000,
                    .max_bytes = 16777216,
                    .issued_at = kReceiptNowMs};
}

TEST(NodeRelayRecordsTest, TheInvitesSignedBytesFollowTheLayout) {
  const RelayInvite invite = Invite();
  EXPECT_EQ(RelayInviteSignedBytes(invite), SignedBytesWriter("pp-browser:relay-invite", 1)
                                                .Raw(World().relay_id.raw())
                                                .Utf8(invite.provider)
                                                .Utf8(invite.invitee_account_id)
                                                .I64(invite.issued_at)
                                                .I64(invite.expires_at)
                                                .Finish({}));
}

TEST(NodeRelayRecordsTest, TheInviteReadsBackFromItsJson) {
  RelayInvite invite = Invite();
  invite.ext = ExtArea::FromEntries({{.type = 0x0042, .value = {1}}}).value();
  const RelayInvite signed_invite = SignRelayInvite(invite, World().provider.Signer()).value();
  const Object json = RelayInviteToJson(signed_invite);
  EXPECT_EQ(json.getString("relay_id").value_or(""), World().relay_id.ToString());
  EXPECT_EQ(RelayInviteFromJson(json).value(), signed_invite);
  Object newer = json;
  newer.set(kRelayInviteVersionKey, int64_t{2});
  EXPECT_TRUE(AppError::IsNewerFormat(RelayInviteFromJson(newer).error()));
  newer.erase(kRelayInviteVersionKey);
  EXPECT_FALSE(AppError::IsNewerFormat(RelayInviteFromJson(newer).error()));
}

TEST(NodeRelayRecordsTest, TheRelayAdmitsByItsOwnersInvite) {
  EXPECT_EQ(Admit(SignedInvite(Invite())), "ok");
  EXPECT_EQ(Admit(SignedInvite(Invite()), 0, kReceiptNowMs, World().other.account_id), "refused") << "another's";
  RelayInvite elsewhere = Invite();
  elsewhere.relay_id = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x09)).value();
  EXPECT_EQ(Admit(SignedInvite(elsewhere)), "refused") << "another relay";
  RelayInvite others = Invite();
  others.provider = World().other.account_id;
  EXPECT_EQ(Admit(SignedInvite(others, World().other)), "refused") << "not the owner's";
  EXPECT_EQ(Admit(SignedInvite(Invite(), World().other)), "refused") << "signed by another key";
}

TEST(NodeRelayRecordsTest, TheInvitesTimeAndTheOwnersRevoke) {
  EXPECT_EQ(Admit(SignedInvite(Invite(kReceiptNowMs, 90 * kReceiptDayMs))), "ok");
  EXPECT_EQ(Admit(SignedInvite(Invite(kReceiptNowMs, 90 * kReceiptDayMs + 1))), "refused") << "over 90 days";
  EXPECT_EQ(Admit(SignedInvite(Invite(kReceiptNowMs + 5 * kReceiptMinuteMs))), "ok") << "5 minutes skew";
  EXPECT_EQ(Admit(SignedInvite(Invite(kReceiptNowMs + 6 * kReceiptMinuteMs))), "refused");
  EXPECT_EQ(Admit(SignedInvite(Invite(kReceiptNowMs - 60 * kReceiptDayMs))), "refused") << "expired";
  EXPECT_EQ(Admit(SignedInvite(Invite()), kReceiptNowMs), "refused") << "issued at the revoke";
  EXPECT_EQ(Admit(SignedInvite(Invite()), kReceiptNowMs - 1), "ok") << "issued after it";
}

TEST(NodeRelayRecordsTest, AnInviteThatNeedsAnUpdateSaysSo) {
  RelayInvite critical = Invite();
  critical.ext = ExtArea::FromEntries({{.type = 0x8042, .value = {1}}}).value();
  EXPECT_EQ(Admit(SignedInvite(critical)), "update");
  Object newer = SignedInvite(Invite());
  newer.set(kRelayInviteVersionKey, int64_t{2});
  EXPECT_EQ(Admit(newer), "update");
}

TEST(NodeRelayRecordsTest, TheOwnersAppRenewsWith30DaysLeft) {
  const RelayInvite invite = Invite(kReceiptNowMs, 90 * kReceiptDayMs);
  EXPECT_FALSE(RelayInviteDueForRenewal(invite, invite.expires_at - kRelayInviteRenewBeforeMs - 1));
  EXPECT_TRUE(RelayInviteDueForRenewal(invite, invite.expires_at - kRelayInviteRenewBeforeMs));
}

TEST(NodeRelayRecordsTest, TheOffersSignedBytesFollowTheLayout) {
  const RelayOffer offer = Offer();
  EXPECT_EQ(RelayOfferSignedBytes(offer), SignedBytesWriter("pp-browser:relay-offer", 1)
                                              .Utf8(offer.provider)
                                              .Raw(World().relay_id.raw())
                                              .U8(1)
                                              .U32(7)
                                              .U64(1000)
                                              .U64(16777216)
                                              .U64(0)
                                              .Utf8("pp_credit")
                                              .U8(1)
                                              .I64(kReceiptNowMs)
                                              .Finish({}));
}

TEST(NodeRelayRecordsTest, TheOfferReadsBackAndVerifiesUnderItsProvider) {
  const RelayOffer offer = SignRelayOffer(Offer(), World().provider.Signer()).value();
  const Object json = RelayOfferToJson(offer);
  EXPECT_EQ(json.getString("who").value_or(""), "friends");
  EXPECT_EQ(json.getObject("price")->getString("period").value_or(""), "month");
  EXPECT_EQ(RelayOfferFromJson(json).value(), offer);
  RelayOffer received;
  EXPECT_TRUE(ReadSignedRelayOffer(json, World().provider.typed_key_b64, &received).accepted());
  EXPECT_EQ(received, offer);
  EXPECT_EQ(ReadSignedRelayOffer(json, World().other.typed_key_b64, nullptr).verdict, SignedVerdict::Forged);
  Object edited = json;
  Object limits = *json.getObject("limits");
  limits.set("retention_days", int64_t{30});
  edited.set("limits", limits);
  EXPECT_EQ(ReadSignedRelayOffer(edited, World().provider.typed_key_b64, nullptr).verdict, SignedVerdict::Forged);
  Object strangers = json;
  strangers.set("who", std::string("strangers"));
  EXPECT_EQ(ReadSignedRelayOffer(strangers, World().provider.typed_key_b64, nullptr).verdict, SignedVerdict::Malformed);
  EXPECT_EQ(RelayOfferServiceRef(offer), "offer:" + World().relay_id.ToString() + ":" + std::to_string(kReceiptNowMs));
}

} // namespace
} // namespace pbr
