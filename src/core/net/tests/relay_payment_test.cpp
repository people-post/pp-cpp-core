// Paying a relay, the app's side (pp-specs contracts/relay/PAYMENT.md): the quote read and checked against the offer,
// the payment request made from it, the relay's offers read, and the client's three calls with their refusals.

#include "core/net/RelayPayment.h"

#include "core/net/RegistrationSignPayload.h"
#include "core/net/certificate/tests/ReceiptTestKeys.h"
#include "core/payment/codec/PayReference.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <deque>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using test::kReceiptMinuteMs;
using test::kReceiptNowMs;
using test::World;

constexpr uint64_t kPrice = 2500000;
const std::string kPeer = "12D3KooWPayRelayAudience";

std::string Reference() {
  PayReferenceBytes bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = static_cast<uint8_t>(0xA0 + i);
  }
  return PayReferenceText(bytes);
}

RelayOffer PricedOffer() {
  RelayOffer offer{.provider = World().provider.account_id,
                   .relay_id = World().relay_id,
                   .retention_days = 7,
                   .max_records = 1000,
                   .max_bytes = 16777216,
                   .price_minor = kPrice,
                   .issued_at = kReceiptNowMs};
  offer.ext = WithRelayPayTo({}, RelayPayTo{.network_id = "pp-testnet", .account = 1042}).value();
  return SignRelayOffer(offer, World().provider.Signer()).value();
}

RelayPayQuote Pending(const uint64_t periods = 3, const uint64_t received = 0) {
  return RelayPayQuote{.state = RelayPayState::kPending,
                       .paid_until = 0,
                       .network = "pp-testnet",
                       .pay_to = 1042,
                       .amount = periods * kPrice,
                       .received = received,
                       .periods = periods,
                       .reference = Reference(),
                       .expires_at = kReceiptNowMs + 60 * kReceiptMinuteMs};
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

struct Fixture {
  std::shared_ptr<ScriptedTransport> transport = std::make_shared<ScriptedTransport>();
  std::shared_ptr<FixedRelayAudience> audience = std::make_shared<FixedRelayAudience>(kPeer);
  RelayPaymentClient client{transport, audience};

  void Answer(const long status, const std::string& body) {
    transport->answers.push_back(RelayAnswer{.status = status, .body = body});
  }
};

TEST(RelayPaymentTest, AQuoteReadsBackFromItsJson) {
  for (const RelayPayQuote& quote : {Pending(), RelayPayQuote{.state = RelayPayState::kFree, .paid_until = 7},
                                     RelayPayQuote{.state = RelayPayState::kNone}}) {
    EXPECT_EQ(RelayPayQuoteFromJson(RelayPayQuoteToJson(quote)).value(), quote);
  }
  const Object free_json = RelayPayQuoteToJson(RelayPayQuote{.state = RelayPayState::kFree});
  EXPECT_EQ(free_json.size(), 3U) << "free: schema_version, state and paid_until only";
  const Object json = RelayPayQuoteToJson(Pending());
  EXPECT_EQ(json.getString("amount").value_or(""), "7500000");
  EXPECT_EQ(json.getString("pay_to").value_or(""), "1042");
}

TEST(RelayPaymentTest, AQuoteThatDoesNotReadIsRefused) {
  auto with = [](const std::string& key, const std::string& value_json) {
    Object json = RelayPayQuoteToJson(Pending());
    json.set(key, pp::common::ParseValue(value_json).value());
    return json;
  };
  EXPECT_TRUE(AppError::IsNewerFormat(RelayPayQuoteFromJson(with("schema_version", "2")).error()));
  for (const Object& json : {with("schema_version", "0"), with("state", R"("paid")"), with("paid_until", "-1"),
                             with("amount", "7500000"), with("amount", R"("07500000")"), with("received", R"("")"),
                             with("pay_to", R"("x")"), with("periods", "0"), with("periods", "13"),
                             with("reference", R"("pp-pay/1:x")"), with("network", R"("")"), with("expires_at", "0")}) {
    EXPECT_FALSE(RelayPayQuoteFromJson(json)) << pp::common::DumpJson(json);
  }
  Object unknown = RelayPayQuoteToJson(Pending());
  unknown.set("later", "x");
  EXPECT_TRUE(RelayPayQuoteFromJson(unknown)) << "unknown keys are ignored";
}

TEST(RelayPaymentTest, AQuoteMatchesItsOffer) {
  const RelayOffer offer = PricedOffer();
  EXPECT_TRUE(RelayPayQuoteMatchesOffer(Pending(), offer));
  EXPECT_TRUE(RelayPayQuoteMatchesOffer(Pending(12), offer));
  RelayPayQuote other_network = Pending();
  other_network.network = "pp-mainnet";
  RelayPayQuote other_account = Pending();
  other_account.pay_to = 1043;
  RelayPayQuote other_amount = Pending();
  other_amount.amount += 1;
  for (const RelayPayQuote& quote : {other_network, other_account, other_amount}) {
    EXPECT_FALSE(RelayPayQuoteMatchesOffer(quote, offer));
  }
  EXPECT_FALSE(RelayPayQuoteMatchesOffer(RelayPayQuote{.state = RelayPayState::kFree}, offer));
  RelayOffer free_offer = offer;
  free_offer.price_minor = 0;
  EXPECT_FALSE(RelayPayQuoteMatchesOffer(Pending(), free_offer)) << "a free offer is not paid";
}

TEST(RelayPaymentTest, ThePaymentRequestIsWhatIsLeftOfAMatchingPendingQuote) {
  const RelayOffer offer = PricedOffer();
  const PayRequest request = PayRequestForQuote(Pending(3, 1000), offer).value();
  EXPECT_EQ(request, (PayRequest{.network = "pp-testnet",
                                 .pay_to = 1042,
                                 .amount = 3 * kPrice - 1000,
                                 .reference = Reference(),
                                 .expires_at = Pending().expires_at}));
  EXPECT_FALSE(PayRequestForQuote(Pending(3, 3 * kPrice), offer)) << "paid in full: no request";
  RelayPayQuote credited = Pending();
  credited.state = RelayPayState::kCredited;
  EXPECT_FALSE(PayRequestForQuote(credited, offer));
  RelayPayQuote mismatch = Pending();
  mismatch.pay_to = 1;
  EXPECT_FALSE(PayRequestForQuote(mismatch, offer));
}

// Admitted before it is final (PAYMENT.md): what is in a block counts against the request, so a payer is not asked
// again while the payment settles; nothing is left once received and seen reach amount, whatever their sum.
TEST(RelayPaymentTest, WhatIsSeenCountsAgainstTheRequest) {
  const RelayOffer offer = PricedOffer();
  RelayPayQuote seen = Pending(3, 1000);
  seen.seen = 2000;
  EXPECT_EQ(PayRequestForQuote(seen, offer).value().amount, 3 * kPrice - 3000);
  seen.seen = 3 * kPrice - 1000;
  EXPECT_FALSE(PayRequestForQuote(seen, offer)) << "fully seen: no request";
  seen.seen = std::numeric_limits<uint64_t>::max();
  EXPECT_FALSE(PayRequestForQuote(seen, offer)) << "more seen than asked: no request, and no sum wraps";
}

TEST(RelayPaymentTest, APendingOrExpiredQuoteCarriesWhatIsSeen) {
  for (const RelayPayState state : {RelayPayState::kPending, RelayPayState::kExpired}) {
    RelayPayQuote quote = Pending(3, 1000);
    quote.state = state;
    quote.seen = 2000;
    quote.admitted_until = Pending().expires_at + 1;
    const Object json = RelayPayQuoteToJson(quote);
    EXPECT_EQ(json.getString("seen").value_or(""), "2000");
    EXPECT_EQ(json.getIf<int64_t>("admitted_until").value_or(0), quote.admitted_until);
    EXPECT_EQ(RelayPayQuoteFromJson(json).value(), quote);
  }
  const Object none_seen = RelayPayQuoteToJson(Pending());
  EXPECT_FALSE(none_seen.contains("seen")) << "absent when 0";
  EXPECT_FALSE(none_seen.contains("admitted_until")) << "absent when not admitted";

  RelayPayQuote credited = Pending(3, 3 * kPrice);
  credited.state = RelayPayState::kCredited;
  Object credited_json = RelayPayQuoteToJson(credited);
  credited_json.set("seen", "5");
  credited_json.set("admitted_until", int64_t{9});
  const RelayPayQuote read = RelayPayQuoteFromJson(credited_json).value();
  EXPECT_EQ(read.seen, 0U) << "a credited quote's are not read";
  EXPECT_EQ(read.admitted_until, 0);

  auto with = [](const std::string& key, const std::string& value_json) {
    Object json = RelayPayQuoteToJson(Pending());
    json.set(key, pp::common::ParseValue(value_json).value());
    return json;
  };
  EXPECT_EQ(RelayPayQuoteFromJson(with("seen", R"("0")")).value().seen, 0U) << "0 reads as absent";
  for (const Object& json : {with("seen", "2000"), with("seen", R"("02000")"), with("seen", R"("")"),
                             with("admitted_until", "0"), with("admitted_until", R"("1")")}) {
    EXPECT_FALSE(RelayPayQuoteFromJson(json)) << pp::common::DumpJson(json);
  }
}

TEST(RelayPaymentTest, OffersThatDoNotCheckOutReadAsNone) {
  const RelayOffer offer = PricedOffer();
  RelayOffer forged = offer;
  forged.retention_days = 30; // the signature no longer holds
  RelayOffer second = offer;  // a second offer for friends
  second.issued_at += 1;
  second = SignRelayOffer(second, World().provider.Signer()).value();
  const Object json = RelayOffersToJson({forged, offer, second});
  const auto read =
      ReadRelayOffers(json, World().relay_id, World().provider.account_id, World().provider.typed_key_b64).value();
  ASSERT_EQ(read.size(), 1U);
  EXPECT_EQ(read.front(), offer);
  EXPECT_TRUE(
      ReadRelayOffers(json, World().relay_id, World().other.account_id, World().provider.typed_key_b64)->empty())
      << "not the owner's";
  EXPECT_TRUE(ReadRelayOffers(RelayOffersToJson({}), World().relay_id, World().provider.account_id,
                              World().provider.typed_key_b64)
                  ->empty())
      << "free";
  Object newer = json;
  newer.set("schema_version", int64_t{2});
  EXPECT_TRUE(AppError::IsNewerFormat(
      ReadRelayOffers(newer, World().relay_id, World().provider.account_id, World().provider.typed_key_b64).error()));
}

TEST(RelayPaymentTest, TheClientReadsTheOffers) {
  Fixture f;
  f.Answer(200, pp::common::DumpJson(RelayOffersToJson({PricedOffer()})));
  const auto offers = f.client.Offers(World().relay_id, World().provider.account_id, World().provider.typed_key_b64);
  ASSERT_TRUE(offers) << offers.error().message;
  EXPECT_EQ(offers->size(), 1U);
  EXPECT_EQ(f.transport->sent.at(0).op, "offers");
}

RelayLimits Limits() {
  return RelayLimits{.grace_s = 2592000,
                     .mailbox = {.retention_days = 7, .max_records = 1000, .max_bytes = 16777216},
                     .store = RelayStoreLimits{.quota_bytes = 268435456,
                                               .max_blob_bytes = 268435456,
                                               .max_hold_s = 0,
                                               .max_pending = 4,
                                               .pending_s = 86400,
                                               .read_bytes_per_day = 4294967296,
                                               .anyone_by = "nobody"}};
}

TEST(RelayPaymentTest, TheRelaysLimitsReadBack) {
  EXPECT_EQ(RelayLimitsFromJson(RelayLimitsToJson(Limits())).value(), Limits());
  RelayLimits no_store = Limits();
  no_store.store.reset();
  EXPECT_EQ(RelayLimitsFromJson(RelayLimitsToJson(no_store)).value(), no_store);
  Object bad = RelayLimitsToJson(Limits());
  Object store = *bad.getObject("store");
  store.set("anyone_by", "everyone");
  bad.set("store", store);
  EXPECT_FALSE(RelayLimitsFromJson(bad));
  EXPECT_FALSE(RelayLimitsFromJson(Object{}));

  EXPECT_TRUE(RelayOfferWithin(PricedOffer(), Limits().mailbox)) << "the same limits";
  RelayMailboxLimits lower = Limits().mailbox;
  lower.max_records = 999;
  EXPECT_FALSE(RelayOfferWithin(PricedOffer(), lower));
}

TEST(RelayPaymentTest, TheOffersAnswerCarriesTheRelaysOwnWord) {
  const RelayEndNotice end = SignRelayEndNotice(RelayEndNotice{.provider = World().provider.account_id,
                                                               .relay_id = World().relay_id,
                                                               .issued_at = kReceiptNowMs,
                                                               .ends_at = kReceiptNowMs + 2592000000},
                                                World().provider.Signer())
                                 .value();
  const RelayOffersAnswer answer{
      .offers = {PricedOffer()}, .payment_networks = {"pp-testnet", "pp-devnet"}, .limits = Limits(), .end = end};
  Fixture f;
  f.Answer(200, pp::common::DumpJson(RelayOffersAnswerToJson(answer)));
  const auto read =
      f.client.OffersAnswer(World().relay_id, World().provider.account_id, World().provider.typed_key_b64);
  ASSERT_TRUE(read) << read.error().message;
  EXPECT_EQ(*read, answer);

  // A relay from before the keys, and keys that do not read: the offers stand.
  Object old = RelayOffersToJson({PricedOffer()});
  const auto plain =
      ReadRelayOffersAnswer(old, World().relay_id, World().provider.account_id, World().provider.typed_key_b64);
  ASSERT_TRUE(plain);
  EXPECT_EQ(plain->offers.size(), 1U);
  EXPECT_TRUE(plain->payment_networks.empty());
  EXPECT_FALSE(plain->limits);
  old.set("payment_networks", Object::array({pp::common::Value(std::string("ok-net")), pp::common::Value(int64_t{3}),
                                             pp::common::Value(std::string(""))}));
  old.set("limits", Object{});
  Object forged = RelayEndNoticeToJson(end);
  forged.set("ends_at", int64_t{1});
  old.set("end", forged);
  const auto odd =
      ReadRelayOffersAnswer(old, World().relay_id, World().provider.account_id, World().provider.typed_key_b64);
  EXPECT_EQ(odd->payment_networks, std::vector<std::string>{"ok-net"});
  EXPECT_FALSE(odd->limits);
  EXPECT_FALSE(odd->end) << "a notice that does not check reads as none";
}

TEST(RelayPaymentTest, OfferSetSaysWhyItWasRefused) {
  Fixture f;
  Object above;
  above.set("error", "x");
  above.set("code", "invalid_request");
  above.set("limits", RelayLimitsToJson(Limits()));
  f.Answer(400, pp::common::DumpJson(above));
  f.Answer(400, R"({"error":"x","code":"invalid_request"})");
  f.Answer(503, R"({"error":"x","code":"payment_unavailable","reason":"no_account"})");
  f.Answer(503, R"({"error":"x","code":"payment_unavailable","reason":"ledger_unreachable"})");
  f.Answer(503, R"({"error":"x","code":"payment_unavailable"})");
  const auto limits = f.client.OfferSet(PricedOffer());
  EXPECT_EQ(limits->outcome, RelayOfferSetOutcome::kRefused);
  EXPECT_EQ(limits->limits, Limits());
  const auto plain = f.client.OfferSet(PricedOffer());
  EXPECT_EQ(plain->outcome, RelayOfferSetOutcome::kRefused);
  EXPECT_FALSE(plain->limits);
  EXPECT_EQ(f.client.OfferSet(PricedOffer())->payment_reason, RelayPaymentUnavailableReason::kNoAccount);
  EXPECT_EQ(f.client.OfferSet(PricedOffer())->payment_reason, RelayPaymentUnavailableReason::kLedgerUnreachable);
  const auto old_relay = f.client.OfferSet(PricedOffer());
  EXPECT_EQ(old_relay->outcome, RelayOfferSetOutcome::kPaymentUnavailable);
  EXPECT_EQ(old_relay->payment_reason, RelayPaymentUnavailableReason::kNone);

  f.Answer(503, R"({"error":"x","code":"payment_unavailable","reason":"history_in_doubt"})");
  const auto quote =
      f.client.Quote(World().account.typed_key_b64, 1, std::nullopt, World().account.Signer(), kReceiptNowMs);
  EXPECT_EQ(quote->outcome, RelayPayQuoteOutcome::kPaymentUnavailable);
  EXPECT_EQ(quote->payment_reason, RelayPaymentUnavailableReason::kHistoryInDoubt);
}

TEST(RelayPaymentTest, TheClientGivesTheEndNotice) {
  Fixture f;
  const RelayEndNotice end = SignRelayEndNotice(RelayEndNotice{.provider = World().provider.account_id,
                                                               .relay_id = World().relay_id,
                                                               .issued_at = kReceiptNowMs,
                                                               .ends_at = 0},
                                                World().provider.Signer())
                                 .value();
  f.Answer(200, "{}");
  f.Answer(400, R"({"error":"x","code":"invalid_request"})");
  f.Answer(500, R"({"error":"x","code":"internal"})");
  EXPECT_EQ(f.client.SetEnd(end).value(), RelayEndSetOutcome::kTaken);
  EXPECT_EQ(f.client.SetEnd(end).value(), RelayEndSetOutcome::kRefused);
  EXPECT_FALSE(f.client.SetEnd(end));
  EXPECT_EQ(f.transport->sent.at(0).op, "end-set");
  EXPECT_EQ(RelayEndNoticeFromJson(f.transport->sent.at(0).body).value(), end);
}

TEST(RelayPaymentTest, TheClientSetsTheOfferAndNamesTheRefusals) {
  Fixture f;
  f.Answer(200, "{}");
  f.Answer(400, R"({"error":"x","code":"invalid_request"})");
  f.Answer(503, R"({"error":"x","code":"payment_unavailable"})");
  f.Answer(500, R"({"error":"x"})");
  const RelayOffer offer = PricedOffer(); // signing is hedged: one signature throughout
  EXPECT_EQ(f.client.SetOffer(offer).value(), RelayOfferSetOutcome::kTaken);
  EXPECT_EQ(f.client.SetOffer(offer).value(), RelayOfferSetOutcome::kRefused);
  EXPECT_EQ(f.client.SetOffer(offer).value(), RelayOfferSetOutcome::kPaymentUnavailable);
  EXPECT_FALSE(f.client.SetOffer(offer));
  EXPECT_EQ(f.transport->sent.at(0).op, "offer-set");
  EXPECT_EQ(f.transport->sent.at(0).body, RelayOfferToJson(offer)) << "the body is the offer";
}

TEST(RelayPaymentTest, AnOwnerOnlyRefusalIsTyped) {
  Fixture f;
  f.Answer(403, R"({"error":"x","code":"owner_only"})");
  f.Answer(403, R"({"error":"x","code":"owner_only"})");
  const auto offer_set = f.client.OfferSet(PricedOffer());
  ASSERT_FALSE(offer_set);
  EXPECT_TRUE(IsOwnerOnly(offer_set.error()));
  EXPECT_FALSE(IsPermanentRelayRefusal(offer_set.error())) << "the owner can change; the relay stays usable";
  const RelayEndNotice end = SignRelayEndNotice(RelayEndNotice{.provider = World().provider.account_id,
                                                               .relay_id = World().relay_id,
                                                               .issued_at = kReceiptNowMs,
                                                               .ends_at = 0},
                                                World().provider.Signer())
                                 .value();
  const auto end_set = f.client.SetEnd(end);
  ASSERT_FALSE(end_set);
  EXPECT_TRUE(IsOwnerOnly(end_set.error()));

  f.Answer(403, R"({"error":"x","code":"invite_required"})");
  const auto other_403 = f.client.OfferSet(PricedOffer());
  ASSERT_FALSE(other_403);
  EXPECT_FALSE(IsOwnerOnly(other_403.error()));
}

TEST(RelayPaymentTest, TheQuoteIsSignedForTheRelay) {
  Fixture f;
  f.Answer(200, pp::common::DumpJson(RelayPayQuoteToJson(Pending())));
  const Object invite{};
  const auto result = f.client.Quote(World().account.typed_key_b64, 3, invite, World().account.Signer(), kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome, RelayPayQuoteOutcome::kAnswered);
  EXPECT_EQ(result->quote, Pending());

  const Object& body = f.transport->sent.at(0).body;
  EXPECT_EQ(f.transport->sent.at(0).op, "pay-quote");
  EXPECT_EQ(body.getString("public_key").value_or(""), World().account.typed_key_b64);
  EXPECT_EQ(body.getIf<int64_t>("periods"), 3);
  EXPECT_NE(body.getObject("invite"), nullptr);
  EXPECT_EQ(body.getIf<int64_t>("sign_version"), 4);
  EXPECT_EQ(body.getString("audience").value_or(""), kPeer);
  const ByteVector bytes = BuildRelayPayQuoteSignBytes(kPeer, World().account.typed_key_b64, 3, kReceiptNowMs);
  const TypedRead key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, World().account.typed_key_b64, "key");
  const TypedRead signature =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, body.getString("signature").value_or(""), "signature");
  EXPECT_TRUE(VerifyTyped(key, bytes, signature));
}

TEST(RelayPaymentTest, TheQuoteNamesItsRefusals) {
  Fixture f;
  f.Answer(403, R"({"error":"x","code":"invite_required"})");
  f.Answer(503, R"({"error":"x","code":"payment_unavailable"})");
  f.Answer(503, R"({"error":"x","code":"busy"})");
  f.Answer(400, R"({"error":"x","code":"invalid_request"})");
  f.Answer(200, R"({"schema_version":1,"state":"none","paid_until":0})");
  const auto ask = [&](const uint64_t periods) {
    return f.client.Quote(World().account.typed_key_b64, periods, std::nullopt, World().account.Signer(),
                          kReceiptNowMs);
  };
  EXPECT_EQ(ask(1)->outcome, RelayPayQuoteOutcome::kInviteRequired);
  EXPECT_EQ(ask(1)->outcome, RelayPayQuoteOutcome::kPaymentUnavailable);
  EXPECT_EQ(ask(1)->outcome, RelayPayQuoteOutcome::kBusy);
  EXPECT_FALSE(ask(1));
  const auto status =
      f.client.QuoteStatus(World().account.typed_key_b64, std::nullopt, World().account.Signer(), kReceiptNowMs);
  ASSERT_TRUE(status);
  EXPECT_EQ(status->quote.state, RelayPayState::kNone);
  EXPECT_EQ(f.transport->sent.back().body.getIf<int64_t>("periods"), 0);
  EXPECT_EQ(f.transport->sent.back().body.getObject("invite"), nullptr);

  const size_t calls = f.transport->sent.size();
  EXPECT_FALSE(ask(13)) << "more than 12 periods is not asked";
  EXPECT_EQ(f.transport->sent.size(), calls);
}

// The owner revoked the account: every pay-quote answer to it carries `"membership": "revoked"` beside its own fields
// (NODE_RELAY_RECORDS.md § Membership), whatever the outcome; a relay from before the key says nothing.
TEST(RelayPaymentTest, AQuoteAnswerSaysWhenTheAccountWasRevoked) {
  Fixture f;
  Object revoked_quote = RelayPayQuoteToJson(Pending());
  SetRelayMembership(revoked_quote, RelayMembership::kRevoked);
  f.Answer(200, pp::common::DumpJson(revoked_quote));
  f.Answer(503, R"({"error":"x","code":"busy","membership":"revoked"})");
  f.Answer(200, pp::common::DumpJson(RelayPayQuoteToJson(Pending())));
  f.Answer(200, R"({"schema_version":1,"state":"none","paid_until":0,"membership":"something_newer"})");
  const auto ask = [&] {
    return f.client.Quote(World().account.typed_key_b64, 1, std::nullopt, World().account.Signer(), kReceiptNowMs);
  };
  const auto answered = ask();
  ASSERT_TRUE(answered);
  EXPECT_EQ(answered->outcome, RelayPayQuoteOutcome::kAnswered);
  EXPECT_EQ(answered->quote, Pending()) << "the quote reads as before";
  EXPECT_EQ(answered->membership, RelayMembership::kRevoked);
  const auto busy = ask();
  ASSERT_TRUE(busy);
  EXPECT_EQ(busy->outcome, RelayPayQuoteOutcome::kBusy);
  EXPECT_EQ(busy->membership, RelayMembership::kRevoked);
  EXPECT_EQ(ask()->membership, RelayMembership::kUnstated) << "a member";
  EXPECT_EQ(ask()->membership, RelayMembership::kUnstated) << "a value this app does not know";
}

TEST(RelayPaymentTest, TheMembershipKeyReadsAndWrites) {
  Object answer;
  EXPECT_EQ(RelayMembershipOf(answer), RelayMembership::kUnstated);
  SetRelayMembership(answer, RelayMembership::kRevoked);
  EXPECT_EQ(answer.getString("membership").value_or(""), "revoked");
  EXPECT_EQ(RelayMembershipOf(answer), RelayMembership::kRevoked);
  SetRelayMembership(answer, RelayMembership::kUnstated);
  EXPECT_FALSE(answer.contains("membership"));
}

} // namespace
} // namespace pp::core
