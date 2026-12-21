// A node relay's invite and offer (pp-specs contracts/relay/NODE_RELAY_RECORDS.md): their signed bytes, their JSON, and
// the checks a relay and an app run on them.

#include "core/net/certificate/NodeRelayRecords.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "common/ValueJson.h"
#include "core/crypto/SignedBytes.h"
#include "core/error/AppError.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <initializer_list>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {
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

TEST(NodeRelayRecordsTest, TheOffersIntegersAreJsonIntegersOnly) {
  const Object json = RelayOfferToJson(SignRelayOffer(Offer(), World().provider.Signer()).value());
  const auto with_limit = [&](const Value& max_records) {
    Object edited = json;
    Object limits = *json.getObject("limits");
    limits.set("max_records", max_records);
    edited.set("limits", limits);
    return edited;
  };
  EXPECT_TRUE(RelayOfferFromJson(with_limit(Value(int64_t{1000}))));
  for (const Value& not_an_integer :
       {Value(std::string("1000")), Value(std::string("0x3e8")), Value(1000.0), Value(int64_t{-1})}) {
    EXPECT_FALSE(RelayOfferFromJson(with_limit(not_an_integer))) << pp::common::DumpJson(not_an_integer);
    EXPECT_EQ(ReadSignedRelayOffer(with_limit(not_an_integer), World().provider.typed_key_b64, nullptr).verdict,
              SignedVerdict::Malformed)
        << pp::common::DumpJson(not_an_integer);
  }
  Object price_as_text = json;
  Object price = *json.getObject("price");
  price.set("amount_minor", std::string("0"));
  price_as_text.set("price", price);
  EXPECT_FALSE(RelayOfferFromJson(price_as_text)) << "the price too";
}

TEST(NodeRelayRecordsTest, AnOfferIsSignedOnlyWithIntegersItsJsonCanCarry) {
  constexpr uint64_t kLargest = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
  RelayOffer largest = Offer();
  largest.max_records = kLargest;
  largest.max_bytes = kLargest;
  largest.price_minor = kLargest;
  // A reader takes any price its JSON carries; SignRelayOffer signs only a payable one, so this is signed by hand.
  RelayOffer signed_largest = largest;
  signed_largest.signature = SignAsProvider(World().provider.Signer(), RelayOfferSignedBytes(largest)).value();
  const auto parsed = pp::common::ParseObject(pp::common::DumpJson(RelayOfferToJson(signed_largest)));
  ASSERT_TRUE(parsed) << "2^63 - 1 is written as a JSON integer";
  RelayOffer received;
  EXPECT_TRUE(ReadSignedRelayOffer(*parsed, World().provider.typed_key_b64, &received).accepted());
  EXPECT_EQ(received, signed_largest);

  for (const int field : {0, 1, 2}) {
    RelayOffer over = Offer();
    (field == 0 ? over.max_records : field == 1 ? over.max_bytes : over.price_minor) = kLargest + 1;
    EXPECT_FALSE(SignRelayOffer(over, World().provider.Signer()))
        << "2^63 is not a JSON integer (field " << field << ")";
  }
}

RelayOffer PricedOffer(const int64_t issued_at = kReceiptNowMs) {
  RelayOffer offer = Offer();
  offer.price_minor = 2500000;
  offer.issued_at = issued_at;
  offer.ext = WithRelayPayTo({}, RelayPayTo{.network_id = "pp-testnet", .account = 1042}).value();
  return offer;
}

/** offer-set at the relay, holding `held` and knowing the network `pp-testnet`. */
RelayOfferSetVerdict Set(const Object& json, const std::vector<RelayOffer>& held = {},
                         const std::vector<std::string>& known = {"pp-testnet"}) {
  return ReceiveRelayOfferSet(json, World().relay_id, World().provider.account_id, World().provider.typed_key_b64, held,
                              known, kReceiptNowMs)
      .verdict;
}

Object SignedOffer(const RelayOffer& offer) {
  return RelayOfferToJson(SignRelayOffer(offer, World().provider.Signer()).value());
}

/** Signed by hand: SignRelayOffer refuses an offer no relay takes. */
Object HandSigned(RelayOffer offer) {
  offer.signature = SignAsProvider(World().provider.Signer(), RelayOfferSignedBytes(offer)).value();
  return RelayOfferToJson(offer);
}

TEST(NodeRelayRecordsTest, ThePayToEntryIsTheNetworkAndTheAccount) {
  const RelayOffer offer = PricedOffer();
  const ExtArea::Entry* entry = offer.ext.Find(kRelayPayToEntryType);
  ASSERT_NE(entry, nullptr);
  std::vector<uint8_t> expected = {0, 0, 0, 0, 0, 0, 0, 10};
  for (const char c : std::string("pp-testnet")) {
    expected.push_back(static_cast<uint8_t>(c));
  }
  for (const uint8_t b : std::initializer_list<uint8_t>{0, 0, 0, 0, 0, 0, 0x04, 0x12}) {
    expected.push_back(b);
  }
  EXPECT_EQ(entry->value, expected);
  EXPECT_EQ(RelayOfferPayTo(offer), (RelayPayTo{.network_id = "pp-testnet", .account = 1042}));
  EXPECT_EQ(RelayOfferPayment(offer).value(), (RelayPayTo{.network_id = "pp-testnet", .account = 1042}));
  EXPECT_FALSE(WithRelayPayTo({}, RelayPayTo{.network_id = "", .account = 1}));

  RelayOffer malformed = Offer();
  malformed.ext =
      ExtArea::FromEntries({{.type = kRelayPayToEntryType, .value = {0, 0, 0, 0, 0, 0, 0, 1, 'x'}}}).value();
  EXPECT_EQ(RelayOfferPayTo(malformed), std::nullopt) << "no account number";
}

TEST(NodeRelayRecordsTest, APricedOfferIsPayableOnlyAsTheContractSays) {
  EXPECT_FALSE(RelayOfferPayment(Offer())) << "free";
  RelayOffer other_currency = PricedOffer();
  other_currency.currency = "other_credit";
  RelayOffer no_period = PricedOffer();
  no_period.period = RelayOfferPeriod::None;
  RelayOffer over_bound = PricedOffer();
  over_bound.price_minor = kMaxRelayOfferPriceMinor + 1;
  RelayOffer at_bound = PricedOffer();
  at_bound.price_minor = kMaxRelayOfferPriceMinor;
  RelayOffer no_pay_to = PricedOffer();
  no_pay_to.ext = {};
  for (const RelayOffer& offer : {other_currency, no_period, over_bound, no_pay_to}) {
    EXPECT_FALSE(RelayOfferPayment(offer));
    EXPECT_FALSE(SignRelayOffer(offer, World().provider.Signer())) << "no relay takes it, so it is not signed";
  }
  EXPECT_TRUE(RelayOfferPayment(at_bound));
  EXPECT_EQ(kMaxRelayOfferPriceMinor * kMaxRelayPayPeriods / kMaxRelayPayPeriods, kMaxRelayOfferPriceMinor)
      << "12 periods at the bound fit a u64";
  // A reader still takes another currency within the bounds: it is the record, not a payable offer.
  RelayOffer read;
  EXPECT_TRUE(ReadSignedRelayOffer(HandSigned(other_currency), World().provider.typed_key_b64, &read).accepted());
}

TEST(NodeRelayRecordsTest, TheRelayTakesItsOwnersNewerPayableOffer) {
  const Object free_offer = SignedOffer(Offer());
  const Object priced = SignedOffer(PricedOffer(kReceiptNowMs + kReceiptMinuteMs));
  EXPECT_EQ(Set(free_offer), RelayOfferSetVerdict::kTaken);
  EXPECT_EQ(Set(priced), RelayOfferSetVerdict::kTaken);
  EXPECT_EQ(Set(priced, {}, {"pp-mainnet"}), RelayOfferSetVerdict::kPaymentUnavailable);
  EXPECT_EQ(Set(free_offer, {}, {}), RelayOfferSetVerdict::kTaken) << "a free offer needs no network";

  const RelayOffer held = RelayOfferFromJson(free_offer).value();
  EXPECT_EQ(Set(free_offer, {held}), RelayOfferSetVerdict::kAlreadyHeld);
  // The held terms signed again are a new record (the signature differs each time) that is not later: refused.
  const Object signed_again = SignedOffer(Offer());
  ASSERT_NE(signed_again.getString("signature"), free_offer.getString("signature"));
  EXPECT_EQ(Set(signed_again, {held}), RelayOfferSetVerdict::kRefused) << "a new record needs a later issued_at";
  RelayOffer later = Offer();
  later.issued_at += kReceiptMinuteMs;
  EXPECT_EQ(Set(SignedOffer(later), {held}), RelayOfferSetVerdict::kTaken) << "the same terms, later";
  EXPECT_EQ(Set(priced, {held}), RelayOfferSetVerdict::kTaken);
  EXPECT_EQ(Set(SignedOffer(PricedOffer(kReceiptNowMs - kReceiptMinuteMs)), {held}), RelayOfferSetVerdict::kRefused)
      << "older than the one held";
  RelayOffer same_time = Offer();
  same_time.retention_days = 30;
  EXPECT_EQ(Set(SignedOffer(same_time), {held}), RelayOfferSetVerdict::kRefused) << "not newer";
}

TEST(NodeRelayRecordsTest, TheRelayRefusesAnyOtherOffer) {
  RelayOffer ahead = Offer();
  ahead.issued_at = kReceiptNowMs + 5 * kReceiptMinuteMs + 1;
  EXPECT_EQ(Set(SignedOffer(ahead)), RelayOfferSetVerdict::kRefused);
  ahead.issued_at = kReceiptNowMs + 5 * kReceiptMinuteMs;
  EXPECT_EQ(Set(SignedOffer(ahead)), RelayOfferSetVerdict::kTaken);

  RelayOffer other_relay = Offer();
  other_relay.relay_id = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x09)).value();
  EXPECT_EQ(Set(SignedOffer(other_relay)), RelayOfferSetVerdict::kRefused);

  RelayOffer other_provider = Offer();
  other_provider.provider = World().other.account_id;
  EXPECT_EQ(Set(RelayOfferToJson(SignRelayOffer(other_provider, World().other.Signer()).value())),
            RelayOfferSetVerdict::kRefused);

  RelayOffer no_pay_to = PricedOffer();
  no_pay_to.ext = {};
  EXPECT_EQ(Set(HandSigned(no_pay_to)), RelayOfferSetVerdict::kRefused);
  RelayOffer over_bound = PricedOffer();
  over_bound.price_minor = kMaxRelayOfferPriceMinor + 1;
  EXPECT_EQ(Set(HandSigned(over_bound)), RelayOfferSetVerdict::kRefused);

  RelayOffer anyone = Offer();
  anyone.who = RelayOfferWho::Anyone;
  EXPECT_EQ(Set(SignedOffer(anyone)), RelayOfferSetVerdict::kRefused) << "not offered to anyone yet";

  Object newer = SignedOffer(Offer());
  newer.set(kRelayOfferVersionKey, int64_t{2});
  EXPECT_EQ(Set(newer), RelayOfferSetVerdict::kUpgradeRequired);
  RelayOffer critical = Offer();
  critical.ext = ExtArea::FromEntries({{.type = 0x8042, .value = {1}}}).value();
  EXPECT_EQ(Set(SignedOffer(critical)), RelayOfferSetVerdict::kUpgradeRequired);

  Object tampered = SignedOffer(Offer());
  tampered.set("issued_at", kReceiptNowMs + 1);
  EXPECT_EQ(Set(tampered), RelayOfferSetVerdict::kRefused);
}

TEST(NodeRelayRecordsTest, AnOfferFromAnyoneButTheOwnerIsOwnerOnly) {
  const auto receive = [](const Object& json, const std::string& owner, const std::string& key) {
    return ReceiveRelayOfferSet(json, World().relay_id, owner, key, {}, {"pp-testnet"}, kReceiptNowMs);
  };
  const Object own = SignedOffer(Offer());
  const RelayOfferSet taken = receive(own, World().provider.account_id, World().provider.typed_key_b64);
  EXPECT_EQ(taken.verdict, RelayOfferSetVerdict::kTaken);
  EXPECT_FALSE(taken.owner_only);

  RelayOffer other_provider = Offer();
  other_provider.provider = World().other.account_id;
  const Object others = RelayOfferToJson(SignRelayOffer(other_provider, World().other.Signer()).value());
  const RelayOfferSet not_the_owners = receive(others, World().provider.account_id, World().provider.typed_key_b64);
  EXPECT_EQ(not_the_owners.verdict, RelayOfferSetVerdict::kRefused);
  EXPECT_TRUE(not_the_owners.owner_only);

  const RelayOfferSet no_owner = receive(own, "", "");
  EXPECT_EQ(no_owner.verdict, RelayOfferSetVerdict::kRefused);
  EXPECT_TRUE(no_owner.owner_only) << "a relay that names no owner refuses everyone the same way";

  const RelayOfferSet no_key = receive(others, World().provider.account_id, "");
  EXPECT_EQ(no_key.verdict, RelayOfferSetVerdict::kRefused);
  EXPECT_FALSE(no_key.owner_only) << "no key of its owner yet: still invalid_request";

  const RelayOfferSet bad_signature = receive(RelayOfferToJson(SignRelayOffer(Offer(), World().other.Signer()).value()),
                                              World().provider.account_id, World().provider.typed_key_b64);
  EXPECT_EQ(bad_signature.verdict, RelayOfferSetVerdict::kRefused);
  EXPECT_FALSE(bad_signature.owner_only) << "a record whose signature fails: still invalid_request";
}

} // namespace
} // namespace pp::core

namespace pp::core {
namespace {

constexpr uint64_t kGraceS = 30 * 24 * 60 * 60;

RelayEndNotice EndNotice(const int64_t issued_at = kReceiptNowMs, const int64_t ends_at = kReceiptNowMs) {
  return RelayEndNotice{
      .provider = World().provider.account_id,
      .relay_id = World().relay_id,
      .issued_at = issued_at,
      .ends_at = ends_at == kReceiptNowMs ? issued_at + static_cast<int64_t>(kGraceS) * 1000 : ends_at};
}

Object SignedEnd(const RelayEndNotice& notice, const test::SeededKey& key = World().provider) {
  return RelayEndNoticeToJson(SignRelayEndNotice(notice, key.Signer()).value());
}

RelayEndSetVerdict SetEnd(const Object& json, const std::optional<RelayEndNotice>& held = std::nullopt) {
  return ReceiveRelayEndSet(json, World().relay_id, World().provider.account_id, World().provider.typed_key_b64, held,
                            kGraceS, kReceiptNowMs)
      .verdict;
}

TEST(NodeRelayRecordsTest, TheEndNoticeIsItsSignedBytesAndReadsBack) {
  const RelayEndNotice notice = SignRelayEndNotice(EndNotice(), World().provider.Signer()).value();
  const ByteVector expected = SignedBytesWriter(kRelayEndDomain, 1)
                                  .Utf8(notice.provider)
                                  .Raw(notice.relay_id.raw())
                                  .I64(notice.issued_at)
                                  .I64(notice.ends_at)
                                  .Finish({});
  EXPECT_EQ(RelayEndNoticeSignedBytes(notice), expected);
  const Object json = RelayEndNoticeToJson(notice);
  EXPECT_EQ(json.getIf<int64_t>("end_version"), 1);
  EXPECT_FALSE(json.contains("ext_b64"));
  EXPECT_EQ(RelayEndNoticeFromJson(json).value(), notice);
  RelayEndNotice read;
  EXPECT_TRUE(ReadSignedRelayEndNotice(json, World().provider.typed_key_b64, &read).accepted());
  EXPECT_EQ(read, notice);

  Object newer = json;
  newer.set("end_version", int64_t{2});
  EXPECT_TRUE(ReadSignedRelayEndNotice(newer, World().provider.typed_key_b64, nullptr).needs_update());
  Object tampered = json;
  tampered.set("ends_at", notice.ends_at + 1);
  EXPECT_FALSE(ReadSignedRelayEndNotice(tampered, World().provider.typed_key_b64, nullptr).accepted());
  RelayEndNotice negative = EndNotice();
  negative.ends_at = -1;
  EXPECT_FALSE(SignRelayEndNotice(negative, World().provider.Signer()));
}

TEST(NodeRelayRecordsTest, TheRelayTakesItsOwnersNewerEndNoticeAtLeastAGracePeriodAhead) {
  const Object notice = SignedEnd(EndNotice());
  EXPECT_EQ(SetEnd(notice), RelayEndSetVerdict::kTaken);
  const RelayEndNotice held = RelayEndNoticeFromJson(notice).value();
  EXPECT_EQ(SetEnd(notice, held), RelayEndSetVerdict::kAlreadyHeld);
  EXPECT_EQ(SetEnd(SignedEnd(EndNotice()), held), RelayEndSetVerdict::kRefused) << "signed again, not later";
  EXPECT_EQ(SetEnd(SignedEnd(EndNotice(kReceiptNowMs + kReceiptMinuteMs, 0)), held), RelayEndSetVerdict::kTaken)
      << "a later withdrawal";

  RelayEndNotice short_notice = EndNotice();
  short_notice.ends_at -= 1;
  EXPECT_EQ(SetEnd(SignedEnd(short_notice)), RelayEndSetVerdict::kRefused) << "less than a grace period ahead";
  EXPECT_EQ(SetEnd(SignedEnd(EndNotice(kReceiptNowMs + 6 * kReceiptMinuteMs))), RelayEndSetVerdict::kRefused)
      << "issued ahead";
  RelayEndNotice other_relay = EndNotice();
  other_relay.relay_id = RelayId::FromRaw(std::vector<uint8_t>(32, 0x77)).value();
  EXPECT_EQ(SetEnd(SignedEnd(other_relay)), RelayEndSetVerdict::kRefused);
  RelayEndNotice not_owner = EndNotice();
  not_owner.provider = World().account.account_id;
  EXPECT_EQ(SetEnd(SignedEnd(not_owner, World().account)), RelayEndSetVerdict::kRefused);
  Object newer = notice;
  newer.set("end_version", int64_t{2});
  EXPECT_EQ(SetEnd(newer), RelayEndSetVerdict::kUpgradeRequired);
}

TEST(NodeRelayRecordsTest, AnEndNoticeFromAnyoneButTheOwnerIsOwnerOnly) {
  const auto receive = [](const Object& json, const std::string& owner, const std::string& key) {
    return ReceiveRelayEndSet(json, World().relay_id, owner, key, std::nullopt, kGraceS, kReceiptNowMs);
  };
  const Object own = SignedEnd(EndNotice());
  EXPECT_FALSE(receive(own, World().provider.account_id, World().provider.typed_key_b64).owner_only);

  RelayEndNotice not_owner = EndNotice();
  not_owner.provider = World().account.account_id;
  const RelayEndSet others =
      receive(SignedEnd(not_owner, World().account), World().provider.account_id, World().provider.typed_key_b64);
  EXPECT_EQ(others.verdict, RelayEndSetVerdict::kRefused);
  EXPECT_TRUE(others.owner_only);

  const RelayEndSet no_owner = receive(own, "", "");
  EXPECT_EQ(no_owner.verdict, RelayEndSetVerdict::kRefused);
  EXPECT_TRUE(no_owner.owner_only);

  EXPECT_FALSE(receive(SignedEnd(not_owner, World().account), World().provider.account_id, "").owner_only)
      << "no key of its owner yet: still invalid_request";
  const RelayEndSet bad_signature =
      receive(SignedEnd(EndNotice(), World().account), World().provider.account_id, World().provider.typed_key_b64);
  EXPECT_EQ(bad_signature.verdict, RelayEndSetVerdict::kRefused);
  EXPECT_FALSE(bad_signature.owner_only);
}

} // namespace
} // namespace pp::core

namespace pp::core {
namespace {

TEST(NodeRelayRecordsTest, AnOfferAboveTheRelaysLimitsIsRefusedWithThem) {
  const RelayMailboxLimits enforced{.retention_days = 7, .max_records = 1000, .max_bytes = 16777216};
  RelayOffer offer = Offer();
  offer.retention_days = 7;
  offer.max_records = 1000;
  offer.max_bytes = 16777216;
  const auto set = [&](const RelayOffer& o) {
    return ReceiveRelayOfferSet(SignedOffer(o), World().relay_id, World().provider.account_id,
                                World().provider.typed_key_b64, {}, {"pp-testnet"}, kReceiptNowMs, enforced);
  };
  EXPECT_EQ(set(offer).verdict, RelayOfferSetVerdict::kTaken) << "the relay's own limits";
  RelayOffer less = offer;
  less.retention_days = 3;
  EXPECT_EQ(set(less).verdict, RelayOfferSetVerdict::kTaken) << "promising less is allowed";
  RelayOffer more = offer;
  more.max_bytes += 1;
  const RelayOfferSet refused = set(more);
  EXPECT_EQ(refused.verdict, RelayOfferSetVerdict::kRefused);
  EXPECT_TRUE(refused.above_limits);

  // The limits come after the newer check and before the network.
  RelayOffer priced = PricedOffer();
  priced.max_bytes = enforced.max_bytes + 1;
  EXPECT_TRUE(set(priced).above_limits);
  priced.max_bytes = enforced.max_bytes;
  priced.max_records = enforced.max_records;
  priced.retention_days = enforced.retention_days;
  const RelayOfferSet unknown_network =
      ReceiveRelayOfferSet(SignedOffer(priced), World().relay_id, World().provider.account_id,
                           World().provider.typed_key_b64, {}, {"pp-mainnet"}, kReceiptNowMs, enforced);
  EXPECT_EQ(unknown_network.verdict, RelayOfferSetVerdict::kPaymentUnavailable);
  EXPECT_EQ(unknown_network.payment_reason, RelayPaymentUnavailableReason::kNoNetwork);
}

TEST(NodeRelayRecordsTest, PaymentUnavailableReasonsReadBothWays) {
  for (const RelayPaymentUnavailableReason reason :
       {RelayPaymentUnavailableReason::kNoNetwork, RelayPaymentUnavailableReason::kLedgerUnreachable,
        RelayPaymentUnavailableReason::kWrongNetwork, RelayPaymentUnavailableReason::kHistoryInDoubt,
        RelayPaymentUnavailableReason::kNoAccount}) {
    EXPECT_EQ(RelayPaymentUnavailableReasonOf(RelayPaymentUnavailableReasonName(reason)), reason);
  }
  EXPECT_EQ(RelayPaymentUnavailableReasonName(RelayPaymentUnavailableReason::kNoAccount), "no_account");
  EXPECT_EQ(RelayPaymentUnavailableReasonOf(""), RelayPaymentUnavailableReason::kNone);
  EXPECT_EQ(RelayPaymentUnavailableReasonOf("melted"), RelayPaymentUnavailableReason::kOther);
}

} // namespace
} // namespace pp::core
