// The node relay's records and paying a relay (pp-specs contracts/relay/NODE_RELAY_RECORDS.md, PAYMENT.md § Vector
// cases): the signed bytes of invites, invite revokes, offers (with the `pay_to` entry) and `relay-pay-quote`; the
// relay's verdicts on invites and on `offer-set`; which offers can be paid; references; payment requests as a wallet
// reads them; and quotes checked against an offer, with the request made from each. Every implementation (pp-node's
// relay, the app through pp-cpp-core) reads pp-specs' vectors/node_relay_vectors.json; PP_WRITE_NODE_RELAY_VECTORS=<path>
// writes a fresh one.
//
// ML-DSA signing is hedged: the signed records are frozen as written and must read as each case says; the rest of the
// file (keys from seeds, the signed bytes, the fields, the verdicts) is what the builders below make.

#include "core/net/RegistrationSignPayload.h"
#include "core/net/RelayPayment.h"
#include "core/net/RelaySignBytes.h"
#include "core/net/certificate/NodeRelayRecords.h"
#include "core/net/certificate/tests/ReceiptTestKeys.h"
#include "core/payment/codec/PayReference.h"
#include "core/payment/codec/PayRequest.h"

#include "core/base/testing/VectorFile.h"
#include "core/crypto/CryptoUtil.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace pp::core {
namespace {

using pp::ExtArea;
using pp::common::Object;
using pp::common::ObjectValue;
using pp::common::Value;
using test::kReceiptDayMs;
using test::kReceiptMinuteMs;
using test::kReceiptNowMs;
using test::ReceiptWorld;
using test::SeededKey;
using test::VectorFile;
using test::WithoutKeys;
using test::World;

const VectorFile kFile{PP_NODE_RELAY_VECTORS_PATH, "PP_WRITE_NODE_RELAY_VECTORS"};
/** The fields that hold a hedged signature. */
const std::set<std::string> kSigned = {"signature"};

constexpr char kNetwork[] = "pp-testnet";
constexpr uint64_t kPayToAccount = 1042;
constexpr uint64_t kPrice = 2500000;

Value Array(std::vector<Value> items) {
  return pp::common::makeArray(std::move(items));
}

std::vector<std::string> Strings(const Object& row, const std::string& key) {
  std::vector<std::string> out;
  if (const pp::common::Array* items = row.getArray(key)) {
    for (const Value& item : items->elements) {
      out.push_back(pp::common::asString(item).value_or(""));
    }
  }
  return out;
}

Value StringArray(const std::vector<std::string>& items) {
  std::vector<Value> out;
  for (const std::string& item : items) {
    out.emplace_back(item);
  }
  return Array(std::move(out));
}

const Object& ObjectAt(const Object& row, const std::string& key) {
  static const Object kEmpty;
  const Object* object = row.getObject(key);
  EXPECT_NE(object, nullptr) << key;
  return object != nullptr ? *object : kEmpty;
}

ExtArea OneEntry(const uint16_t type) {
  return ExtArea::FromEntries({{.type = type, .value = {0xca, 0xfe}}}).value();
}

// ---- Invites ----

RelayInvite Invite(const int64_t issued_at = kReceiptNowMs, const int64_t lasts = 60 * kReceiptDayMs) {
  return RelayInvite{.relay_id = World().relay_id,
                     .provider = World().provider.account_id,
                     .invitee_account_id = World().account.account_id,
                     .issued_at = issued_at,
                     .expires_at = issued_at + lasts};
}

Object SignedInvite(const RelayInvite& invite, const SeededKey& key = World().provider) {
  return RelayInviteToJson(SignRelayInvite(invite, key.Signer()).value());
}

/** The relay's answer: "accepted", "invite_required" or "relay_upgrade_required". */
std::string Admit(const Object& json, const std::string& invitee, const int64_t revoked_at, const int64_t now_ms) {
  const auto read = ReceiveRelayInvite(json, World().relay_id, World().provider.account_id, invitee,
                                       World().provider.typed_key_b64, revoked_at, now_ms);
  if (read) {
    return "accepted";
  }
  return AppError::IsNewerFormat(read.error()) ? "relay_upgrade_required" : "invite_required";
}

struct InviteCase {
  std::string name;
  Object invite;
  std::string invitee = World().account.account_id;
  int64_t revoked_at = 0;
  int64_t now_ms = kReceiptNowMs;
  std::string verdict;
};

std::vector<InviteCase> InviteCases() {
  const ReceiptWorld& w = World();
  std::vector<InviteCase> cases;
  cases.push_back({.name = "accepted", .invite = SignedInvite(Invite()), .verdict = "accepted"});
  cases.push_back({.name = "another_invitee",
                   .invite = SignedInvite(Invite()),
                   .invitee = w.other.account_id,
                   .verdict = "invite_required"});
  RelayInvite elsewhere = Invite();
  elsewhere.relay_id = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x09)).value();
  cases.push_back({.name = "another_relay", .invite = SignedInvite(elsewhere), .verdict = "invite_required"});
  RelayInvite others = Invite();
  others.provider = w.other.account_id;
  cases.push_back({.name = "not_the_owners", .invite = SignedInvite(others, w.other), .verdict = "invite_required"});
  cases.push_back(
      {.name = "signed_by_another_key", .invite = SignedInvite(Invite(), w.other), .verdict = "invite_required"});
  cases.push_back({.name = "expired",
                   .invite = SignedInvite(Invite(kReceiptNowMs - 60 * kReceiptDayMs)),
                   .verdict = "invite_required"});
  cases.push_back({.name = "issued_5_minutes_ahead",
                   .invite = SignedInvite(Invite(kReceiptNowMs + 5 * kReceiptMinuteMs)),
                   .verdict = "accepted"});
  cases.push_back({.name = "issued_more_than_5_minutes_ahead",
                   .invite = SignedInvite(Invite(kReceiptNowMs + 5 * kReceiptMinuteMs + 1)),
                   .verdict = "invite_required"});
  cases.push_back({.name = "lasts_90_days",
                   .invite = SignedInvite(Invite(kReceiptNowMs, 90 * kReceiptDayMs)),
                   .verdict = "accepted"});
  cases.push_back({.name = "lasts_more_than_90_days",
                   .invite = SignedInvite(Invite(kReceiptNowMs, 90 * kReceiptDayMs + 1)),
                   .verdict = "invite_required"});
  cases.push_back({.name = "revoked_when_issued",
                   .invite = SignedInvite(Invite()),
                   .revoked_at = kReceiptNowMs,
                   .verdict = "invite_required"});
  cases.push_back({.name = "issued_after_a_revoke",
                   .invite = SignedInvite(Invite()),
                   .revoked_at = kReceiptNowMs - 1,
                   .verdict = "accepted"});
  Object newer = SignedInvite(Invite());
  newer.set(kRelayInviteVersionKey, int64_t{2});
  cases.push_back({.name = "newer_version", .invite = newer, .verdict = "relay_upgrade_required"});
  RelayInvite critical = Invite();
  critical.ext = OneEntry(0x8042);
  cases.push_back(
      {.name = "unknown_critical_entry", .invite = SignedInvite(critical), .verdict = "relay_upgrade_required"});
  RelayInvite non_critical = Invite();
  non_critical.ext = OneEntry(0x0042);
  cases.push_back({.name = "unknown_non_critical_entry", .invite = SignedInvite(non_critical), .verdict = "accepted"});
  return cases;
}

// ---- Offers ----

RelayOffer FreeOffer(const int64_t issued_at = kReceiptNowMs) {
  return RelayOffer{.provider = World().provider.account_id,
                    .relay_id = World().relay_id,
                    .retention_days = 7,
                    .max_records = 1000,
                    .max_bytes = 16777216,
                    .issued_at = issued_at};
}

RelayOffer PricedOffer(const int64_t issued_at = kReceiptNowMs, const std::string& network = kNetwork) {
  RelayOffer offer = FreeOffer(issued_at);
  offer.price_minor = kPrice;
  offer.ext = WithRelayPayTo({}, RelayPayTo{.network_id = network, .account = kPayToAccount}).value();
  return offer;
}

/** Signed as its fields are, payable or not (SignRelayOffer signs only what a relay takes). */
Object SignedOffer(RelayOffer offer, const SeededKey& key = World().provider) {
  offer.signature = SignAsProvider(key.Signer(), RelayOfferSignedBytes(offer)).value();
  return RelayOfferToJson(offer);
}

struct OfferCase {
  std::string name;
  RelayOffer offer;
};

/** Offers as records: each reads, and is payable or not (PAYMENT.md § The price). */
std::vector<OfferCase> OfferCases() {
  std::vector<OfferCase> cases;
  cases.push_back({"free", FreeOffer()});
  cases.push_back({"priced", PricedOffer()});
  RelayOffer at_bound = PricedOffer();
  at_bound.price_minor = kMaxRelayOfferPriceMinor;
  cases.push_back({"price_at_the_bound", at_bound});
  RelayOffer over_bound = PricedOffer();
  over_bound.price_minor = kMaxRelayOfferPriceMinor + 1;
  cases.push_back({"price_one_above_the_bound", over_bound});
  RelayOffer other_currency = PricedOffer();
  other_currency.currency = "other_credit";
  cases.push_back({"priced_in_another_currency", other_currency});
  RelayOffer no_period = PricedOffer();
  no_period.period = RelayOfferPeriod::None;
  cases.push_back({"priced_with_period_none", no_period});
  RelayOffer no_pay_to = PricedOffer();
  no_pay_to.ext = {};
  cases.push_back({"priced_without_pay_to", no_pay_to});
  RelayOffer malformed_pay_to = PricedOffer();
  malformed_pay_to.ext =
      ExtArea::FromEntries({{.type = kRelayPayToEntryType, .value = {0, 0, 0, 0, 0, 0, 0, 1, 'x'}}}).value();
  cases.push_back({"priced_with_a_malformed_pay_to", malformed_pay_to});
  return cases;
}

/** Offer JSON a reader refuses (the record, before any key). */
std::vector<std::pair<std::string, Object>> UnreadableOffers() {
  const Object good = SignedOffer(FreeOffer());
  Object who = good;
  who.set("who", "strangers");
  Object price_string = good;
  Object price = *good.getObject("price");
  price.set("amount_minor", "0");
  price_string.set("price", price);
  Object period = good;
  price = *good.getObject("price");
  price.set("period", "week");
  period.set("price", price);
  return {{"unknown_who", who}, {"price_as_a_string", price_string}, {"unknown_period", period}};
}

std::string OfferSetName(const RelayOfferSetVerdict verdict) {
  switch (verdict) {
    case RelayOfferSetVerdict::kTaken:
      return "taken";
    case RelayOfferSetVerdict::kAlreadyHeld:
      return "already_held";
    case RelayOfferSetVerdict::kRefused:
      return "invalid_request";
    case RelayOfferSetVerdict::kPaymentUnavailable:
      return "payment_unavailable";
    case RelayOfferSetVerdict::kUpgradeRequired:
      return "relay_upgrade_required";
  }
  return "invalid_request";
}

struct OfferSetCase {
  std::string name;
  Object offer;
  std::vector<Object> held;
  std::vector<std::string> known_networks = {kNetwork};
};

std::vector<OfferSetCase> OfferSetCases() {
  const ReceiptWorld& w = World();
  const Object held_priced = SignedOffer(PricedOffer(kReceiptNowMs));
  std::vector<OfferSetCase> cases;
  cases.push_back({.name = "free", .offer = SignedOffer(FreeOffer())});
  cases.push_back({.name = "free_with_no_network", .offer = SignedOffer(FreeOffer()), .known_networks = {}});
  cases.push_back({.name = "priced", .offer = SignedOffer(PricedOffer())});
  cases.push_back({.name = "priced_on_a_network_the_relay_cannot_read",
                   .offer = SignedOffer(PricedOffer()),
                   .known_networks = {"pp-mainnet"}});
  cases.push_back({.name = "the_held_offer_again", .offer = held_priced, .held = {held_priced}});
  cases.push_back({.name = "newer_than_the_held_offer",
                   .offer = SignedOffer(PricedOffer(kReceiptNowMs + kReceiptMinuteMs)),
                   .held = {held_priced}});
  // The held terms signed again: a new record (an ML-DSA signature differs each time), not later, so refused.
  Object signed_again = SignedOffer(PricedOffer(kReceiptNowMs));
  EXPECT_NE(signed_again.getString("signature"), held_priced.getString("signature"));
  cases.push_back({.name = "the_held_terms_signed_again", .offer = signed_again, .held = {held_priced}});
  RelayOffer same_time = PricedOffer();
  same_time.retention_days = 30;
  cases.push_back({.name = "not_newer_than_the_held_offer", .offer = SignedOffer(same_time), .held = {held_priced}});
  cases.push_back({.name = "older_priced_on_an_unknown_network",
                   .offer = SignedOffer(PricedOffer(kReceiptNowMs - kReceiptMinuteMs, "pp-othernet")),
                   .held = {held_priced}});
  RelayOffer elsewhere = PricedOffer();
  elsewhere.relay_id = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x09)).value();
  cases.push_back({.name = "another_relay", .offer = SignedOffer(elsewhere)});
  RelayOffer others = PricedOffer();
  others.provider = w.other.account_id;
  cases.push_back({.name = "not_the_owners", .offer = SignedOffer(others, w.other)});
  cases.push_back({.name = "signed_by_another_key", .offer = SignedOffer(PricedOffer(), w.other)});
  RelayOffer anyone = FreeOffer();
  anyone.who = RelayOfferWho::Anyone;
  cases.push_back({.name = "to_anyone", .offer = SignedOffer(anyone)});
  cases.push_back(
      {.name = "issued_5_minutes_ahead", .offer = SignedOffer(PricedOffer(kReceiptNowMs + 5 * kReceiptMinuteMs))});
  cases.push_back({.name = "issued_more_than_5_minutes_ahead",
                   .offer = SignedOffer(PricedOffer(kReceiptNowMs + 5 * kReceiptMinuteMs + 1))});
  for (const OfferCase& c : OfferCases()) {
    if (c.name != "free" && c.name != "priced") {
      cases.push_back({.name = c.name, .offer = SignedOffer(c.offer)});
    }
  }
  Object newer = SignedOffer(PricedOffer());
  newer.set(kRelayOfferVersionKey, int64_t{2});
  cases.push_back({.name = "newer_version", .offer = newer});
  RelayOffer critical = PricedOffer();
  critical.ext = WithRelayPayTo(OneEntry(0x8042), {.network_id = kNetwork, .account = kPayToAccount}).value();
  cases.push_back({.name = "unknown_critical_entry", .offer = SignedOffer(critical)});
  Object forged_critical = SignedOffer(critical);
  forged_critical.set("issued_at", kReceiptNowMs - 1);
  cases.push_back({.name = "unknown_critical_entry_signature_fails", .offer = forged_critical});
  RelayOffer non_critical = PricedOffer();
  non_critical.ext = WithRelayPayTo(OneEntry(0x0042), {.network_id = kNetwork, .account = kPayToAccount}).value();
  cases.push_back({.name = "unknown_non_critical_entry", .offer = SignedOffer(non_critical)});
  return cases;
}

RelayOfferSetVerdict SetVerdict(const Object& offer, const std::vector<Object>& held_json,
                                const std::vector<std::string>& known) {
  std::vector<RelayOffer> held;
  for (const Object& json : held_json) {
    held.push_back(RelayOfferFromJson(json).value());
  }
  return ReceiveRelayOfferSet(offer, World().relay_id, World().provider.account_id, World().provider.typed_key_b64,
                              held, known, kReceiptNowMs)
      .verdict;
}

// ---- Payment ----

PayReferenceBytes Counting() {
  PayReferenceBytes bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = static_cast<uint8_t>(i);
  }
  return bytes;
}

PayReferenceBytes High() {
  PayReferenceBytes bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = static_cast<uint8_t>(0xF0 + i);
  }
  return bytes;
}

PayRequest TheRequest() {
  return PayRequest{.network = kNetwork,
                    .pay_to = kPayToAccount,
                    .amount = 3 * kPrice,
                    .reference = PayReferenceText(Counting()),
                    .expires_at = kReceiptNowMs + 60 * kReceiptMinuteMs};
}

/** `pp-pay-v1:` and the unpadded base64url of `json` as written (a request no writer here makes: unknown keys, bad fields). */
std::string RequestTextOfJson(const std::string& json) {
  static const char kAlphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  std::string encoded;
  uint32_t bits = 0;
  int count = 0;
  for (const char c : json) {
    bits = (bits << 8) | static_cast<uint8_t>(c);
    count += 8;
    while (count >= 6) {
      count -= 6;
      encoded.push_back(kAlphabet[(bits >> count) & 0x3F]);
    }
  }
  if (count > 0) {
    encoded.push_back(kAlphabet[(bits << (6 - count)) & 0x3F]);
  }
  return std::string(kPayRequestPrefix) + encoded;
}

std::string RequestVerdictName(const PayRequestVerdict verdict) {
  switch (verdict) {
    case PayRequestVerdict::kAccepted:
      return "accepted";
    case PayRequestVerdict::kMalformed:
      return "malformed";
    case PayRequestVerdict::kNetworkNotHeld:
      return "network_not_held";
  }
  return "malformed";
}

struct RequestCase {
  std::string name;
  /** The request's JSON text, when the case is one (else the text alone). */
  std::optional<std::string> json;
  std::string text;
  std::vector<std::string> held_networks = {kNetwork};
};

std::vector<RequestCase> RequestCases() {
  const std::string canonical = pp::common::DumpJson(PayRequestToJson(TheRequest()));
  auto with = [](const std::string& key, const std::string& value_json) {
    Object json = PayRequestToJson(TheRequest());
    json.set(key, pp::common::ParseValue(value_json).value());
    return pp::common::DumpJson(json);
  };
  const std::string unknown_key =
      R"({"network":"pp-testnet","pay_to":"1042","amount":"7500000","reference":"pp-pay/1:AAECAwQFBgcICQoLDA0ODw",)"
      R"("expires_at":1796173200000,"memo":{"later":1}})";
  std::vector<RequestCase> cases;
  cases.push_back({.name = "accepted", .json = canonical, .text = PayRequestText(TheRequest())});
  cases.push_back({.name = "unknown_key_ignored", .json = unknown_key, .text = RequestTextOfJson(unknown_key)});
  cases.push_back({.name = "another_network",
                   .json = canonical,
                   .text = PayRequestText(TheRequest()),
                   .held_networks = {"pp-mainnet"}});
  for (const auto& [name, json] : std::vector<std::pair<std::string, std::string>>{
           {"amount_zero", with("amount", R"("0")")},
           {"amount_a_number", with("amount", "7500000")},
           {"amount_leading_zero", with("amount", R"("07500000")")},
           {"amount_above_u64", with("amount", R"("18446744073709551616")")},
           {"pay_to_a_number", with("pay_to", "1042")},
           {"reference_15_bytes", with("reference", R"("pp-pay/1:AAECAwQFBgcICQoLDA0O")")},
           {"expires_at_a_string", with("expires_at", R"("1796173200000")")},
           {"network_empty", with("network", R"("")")}}) {
    cases.push_back({.name = name, .json = json, .text = RequestTextOfJson(json)});
  }
  cases.push_back({.name = "padded", .text = PayRequestText(TheRequest()) + "="});
  cases.push_back({.name = "another_prefix", .text = "pp-pay-v2:" + PayRequestText(TheRequest()).substr(10)});
  return cases;
}

RelayPayQuote Quote(const RelayPayState state = RelayPayState::kPending, const uint64_t received = 0) {
  return RelayPayQuote{.state = state,
                       .paid_until = 0,
                       .network = kNetwork,
                       .pay_to = kPayToAccount,
                       .amount = 3 * kPrice,
                       .received = received,
                       .periods = 3,
                       .reference = PayReferenceText(Counting()),
                       .expires_at = kReceiptNowMs + 60 * kReceiptMinuteMs};
}

struct QuoteCase {
  std::string name;
  /** The offer's case name (OfferCases). */
  std::string offer;
  RelayPayQuote quote;
};

std::vector<QuoteCase> QuoteCases() {
  std::vector<QuoteCase> cases;
  cases.push_back({"matches", "priced", Quote()});
  cases.push_back({"partly_received", "priced", Quote(RelayPayState::kPending, 1000)});
  cases.push_back({"fully_received", "priced", Quote(RelayPayState::kPending, 3 * kPrice)});
  cases.push_back({"credited", "priced", Quote(RelayPayState::kCredited, 3 * kPrice)});
  // Admitted before it is final: what is in a block counts against the request, so a payer is not asked again.
  RelayPayQuote partly_seen = Quote(RelayPayState::kPending, 1000);
  partly_seen.seen = 2000;
  partly_seen.admitted_until = 0;
  cases.push_back({"partly_seen", "priced", partly_seen});
  RelayPayQuote fully_seen = Quote(RelayPayState::kPending, 1000);
  fully_seen.seen = 3 * kPrice - 1000;
  fully_seen.admitted_until = kReceiptNowMs + 25 * 60 * kReceiptMinuteMs;
  cases.push_back({"fully_seen", "priced", fully_seen});
  RelayPayQuote other_account = Quote();
  other_account.pay_to = kPayToAccount + 1;
  cases.push_back({"another_pay_to", "priced", other_account});
  RelayPayQuote other_network = Quote();
  other_network.network = "pp-mainnet";
  cases.push_back({"another_network", "priced", other_network});
  RelayPayQuote other_amount = Quote();
  other_amount.amount += 1;
  cases.push_back({"another_amount", "priced", other_amount});
  cases.push_back({"offer_in_another_currency", "priced_in_another_currency", Quote()});
  cases.push_back({"free", "priced", RelayPayQuote{.state = RelayPayState::kFree, .paid_until = 0}});
  cases.push_back({"none", "priced", RelayPayQuote{.state = RelayPayState::kNone, .paid_until = kReceiptNowMs}});
  return cases;
}

/** What the app makes of `quote` under `offer`: the request's text, or null. */
Value RequestFor(const RelayPayQuote& quote, const RelayOffer& offer) {
  const auto request = PayRequestForQuote(quote, offer);
  return request ? Value(PayRequestText(*request)) : Value(pp::common::Null{});
}

// ---- The file ----

Object SignBytesRow(const std::string& name, const std::string& key, Object fields, const ByteVector& bytes) {
  fields.erase("signature");
  Object row;
  row.set("name", name);
  row.set(key, fields);
  row.set("signed_bytes_hex", BytesToHex(bytes));
  return row;
}

Object BuildVectors() {
  const ReceiptWorld& w = World();
  Object root;
  root.set("description",
           "The node relay's records (pp-specs contracts/relay/NODE_RELAY_RECORDS.md: invites, invite revokes, "
           "offers and their pay_to entry, offer-set) and paying a relay (contracts/relay/PAYMENT.md: relay-pay-quote, "
           "references, payment requests, quotes against an offer). ML-DSA-65 keys from 32 bytes of the seed byte; "
           "signatures are hedged, so signed records are as written.");
  root.set("format", int64_t{1});
  root.set("now_ms", kReceiptNowMs);
  Object keys;
  for (const SeededKey* key : {&w.provider, &w.account, &w.other, &w.relay_transport}) {
    Object k;
    k.set("seed_hex", BytesToHex(ByteVector(pp::crypto::kMlDsa65SeedBytes, key->seed)));
    k.set("typed_public_key_b64", key->typed_key_b64);
    k.set("account_id", key->account_id);
    k.set("peer_id", key->peer_id);
    keys.set(key->name, k);
  }
  root.set("keys", keys);
  root.set("relay_id", w.relay_id.ToString());
  root.set("relay_owner", w.provider.account_id);

  // Invites.
  {
    Object section;
    section.set("domain", std::string(kRelayInviteDomain));
    RelayInvite with_entry = Invite();
    with_entry.ext = OneEntry(0x0042);
    std::vector<Value> sign_bytes;
    for (const auto& [name, invite] : std::vector<std::pair<std::string, RelayInvite>>{
             {"empty_area", Invite()}, {"non_critical_entry", with_entry}}) {
      sign_bytes.push_back(
          ObjectValue(SignBytesRow(name, "invite", RelayInviteToJson(invite), RelayInviteSignedBytes(invite))));
    }
    section.set("sign_bytes", Array(std::move(sign_bytes)));
    std::vector<Value> rows;
    for (const InviteCase& c : InviteCases()) {
      Object row;
      row.set("name", c.name);
      row.set("invite", c.invite);
      row.set("invitee_account_id", c.invitee);
      row.set("revoked_at", c.revoked_at);
      row.set("now_ms", c.now_ms);
      row.set("verdict", c.verdict);
      rows.push_back(ObjectValue(row));
    }
    section.set("cases", Array(std::move(rows)));
    root.set("invites", section);
  }

  // Invite revokes (a signed call at sign version 4).
  {
    Object section;
    section.set("domain", std::string(kRelayInviteRevokeDomain));
    std::vector<Value> rows;
    for (const bool delete_mail : {false, true}) {
      Object row;
      row.set("name", delete_mail ? "delete_mail" : "keep_mail");
      row.set("audience", w.relay_transport.peer_id);
      row.set("account_id", w.provider.account_id);
      row.set("invitee_account_id", w.account.account_id);
      row.set("delete_mail", delete_mail);
      row.set("timestamp", kReceiptNowMs);
      row.set("signed_bytes_hex",
              BytesToHex(BuildRelayInviteRevokeSignBytes(w.relay_transport.peer_id, w.provider.account_id,
                                                         w.account.account_id, delete_mail, kReceiptNowMs)));
      rows.push_back(ObjectValue(row));
    }
    section.set("cases", Array(std::move(rows)));
    root.set("invite_revokes", section);
  }

  // Offers: the records, which are payable, which a reader refuses, and offer-set.
  {
    Object section;
    section.set("domain", std::string(kRelayOfferDomain));
    section.set("offer_set_answers",
                "taken and already_held are one answer on the wire, 200 {}; invalid_request (400), "
                "payment_unavailable (503) and relay_upgrade_required (400) are refusals with that code");
    section.set("pay_to_entry_type", int64_t{kRelayPayToEntryType});
    section.set("max_price_minor", PayDecimal(kMaxRelayOfferPriceMinor));
    std::vector<Value> sign_bytes;
    for (const auto& [name, offer] :
         std::vector<std::pair<std::string, RelayOffer>>{{"free", FreeOffer()}, {"priced", PricedOffer()}}) {
      Object row = SignBytesRow(name, "offer", RelayOfferToJson(offer), RelayOfferSignedBytes(offer));
      if (const ExtArea::Entry* entry = offer.ext.Find(kRelayPayToEntryType)) {
        row.set("pay_to_value_hex", BytesToHex(entry->value));
      }
      sign_bytes.push_back(ObjectValue(row));
    }
    section.set("sign_bytes", Array(std::move(sign_bytes)));

    std::vector<Value> records;
    for (const OfferCase& c : OfferCases()) {
      Object row;
      row.set("name", c.name);
      row.set("offer", SignedOffer(c.offer));
      const auto payment = RelayOfferIsPriced(c.offer) ? RelayOfferPayment(c.offer) : Roe<RelayPayTo>(Error("free"));
      row.set("priced", RelayOfferIsPriced(c.offer));
      row.set("payable", static_cast<bool>(payment));
      if (payment) {
        Object pay_to;
        pay_to.set("network", payment->network_id);
        pay_to.set("account", PayDecimal(payment->account));
        row.set("pay_to", pay_to);
      }
      records.push_back(ObjectValue(row));
    }
    section.set("records", Array(std::move(records)));

    std::vector<Value> unreadable;
    for (const auto& [name, json] : UnreadableOffers()) {
      Object row;
      row.set("name", name);
      row.set("offer", json);
      unreadable.push_back(ObjectValue(row));
    }
    section.set("unreadable", Array(std::move(unreadable)));

    std::vector<Value> sets;
    for (const OfferSetCase& c : OfferSetCases()) {
      Object row;
      row.set("name", c.name);
      row.set("offer", c.offer);
      std::vector<Value> held;
      for (const Object& h : c.held) {
        held.push_back(ObjectValue(h));
      }
      row.set("held", Array(std::move(held)));
      row.set("known_networks", StringArray(c.known_networks));
      row.set("verdict", OfferSetName(SetVerdict(c.offer, c.held, c.known_networks)));
      sets.push_back(ObjectValue(row));
    }
    section.set("offer_set", Array(std::move(sets)));
    root.set("offers", section);
  }

  // The quote call's signed bytes.
  {
    Object section;
    section.set("domain", std::string(kRelayPayQuoteDomain));
    std::vector<Value> rows;
    for (const uint64_t periods : {uint64_t{3}, uint64_t{0}}) {
      Object row;
      row.set("name", periods == 0 ? "status" : "three_periods");
      row.set("audience", w.relay_transport.peer_id);
      row.set("public_key", w.account.typed_key_b64);
      row.set("periods", static_cast<int64_t>(periods));
      row.set("timestamp", kReceiptNowMs);
      row.set("signed_bytes_hex", BytesToHex(BuildRelayPayQuoteSignBytes(
                                      w.relay_transport.peer_id, w.account.typed_key_b64, periods, kReceiptNowMs)));
      rows.push_back(ObjectValue(row));
    }
    section.set("cases", Array(std::move(rows)));
    root.set("pay_quote", section);
  }

  // References.
  {
    std::vector<Value> rows;
    for (const auto& [name, bytes] :
         std::vector<std::pair<std::string, PayReferenceBytes>>{{"counting", Counting()}, {"high", High()}}) {
      Object row;
      row.set("name", name);
      row.set("bytes_hex", BytesToHex(ByteVector(bytes.begin(), bytes.end())));
      row.set("text", PayReferenceText(bytes));
      rows.push_back(ObjectValue(row));
    }
    root.set("references", Array(std::move(rows)));
    root.set("unreadable_references",
             StringArray({"pp-pay/1:AAECAwQFBgcICQoLDA0ODx", "pp-pay/1:AAECAwQFBgcICQoLDA0O",
                          "pp-pay/1:AAECAwQFBgcICQoLDA0ODw==", "pp-pay/2:AAECAwQFBgcICQoLDA0ODw",
                          " pp-pay/1:AAECAwQFBgcICQoLDA0ODw", "pp-pay/1:AAECAwQFBgcICQoLDA0OD+"}));
  }

  // Payment requests, as a wallet reads them.
  {
    std::vector<Value> rows;
    for (const RequestCase& c : RequestCases()) {
      Object row;
      row.set("name", c.name);
      row.set("text", c.text);
      if (c.json) {
        row.set("json", *c.json);
      }
      row.set("held_networks", StringArray(c.held_networks));
      const PayRequestRead read = ReadPayRequest(c.text, c.held_networks);
      row.set("verdict", RequestVerdictName(read.verdict));
      if (read.verdict != PayRequestVerdict::kMalformed) {
        row.set("request", PayRequestToJson(read.request));
      }
      rows.push_back(ObjectValue(row));
    }
    root.set("payment_requests", Array(std::move(rows)));
  }

  // Quotes against an offer, and the request the app makes from each.
  {
    std::vector<Value> rows;
    for (const QuoteCase& c : QuoteCases()) {
      RelayOffer offer;
      for (const OfferCase& o : OfferCases()) {
        if (o.name == c.offer) {
          offer = o.offer;
        }
      }
      Object row;
      row.set("name", c.name);
      row.set("offer", c.offer);
      row.set("quote", RelayPayQuoteToJson(c.quote));
      row.set("matches", RelayPayQuoteMatchesOffer(c.quote, offer));
      row.set("request", RequestFor(c.quote, offer));
      rows.push_back(ObjectValue(row));
    }
    root.set("quotes", Array(std::move(rows)));
  }
  return root;
}

// ---- Reading a file ----

std::vector<const Object*> Rows(const Object& parent, const std::string& key) {
  std::vector<const Object*> out;
  const pp::common::Array* items = parent.getArray(key);
  EXPECT_NE(items, nullptr) << key;
  if (items != nullptr) {
    for (const Value& item : items->elements) {
      out.push_back(pp::common::asObject(item));
    }
  }
  return out;
}

/** A typed signature from the file's first case of `section`: the fields read with it (only they are signed). */
std::string AnySignature(const Object& section, const std::string& rows, const std::string& record) {
  const std::vector<const Object*> all = Rows(section, rows);
  return all.empty() || all.front() == nullptr ? std::string()
                                               : ObjectAt(*all.front(), record).getString("signature").value_or("");
}

void ExpectTheSignedBytesAreTheFields(const Object& file) {
  const Object invites = ObjectAt(file, "invites");
  const std::string invite_signature = AnySignature(invites, "cases", "invite");
  for (const Object* row : Rows(invites, "sign_bytes")) {
    Object json = ObjectAt(*row, "invite");
    json.set("signature", invite_signature);
    const auto invite = RelayInviteFromJson(json);
    ASSERT_TRUE(invite) << invite.error().message;
    EXPECT_EQ(BytesToHex(RelayInviteSignedBytes(*invite)), row->getString("signed_bytes_hex").value_or(""));
  }
  const Object offers = ObjectAt(file, "offers");
  const std::string offer_signature = AnySignature(offers, "records", "offer");
  for (const Object* row : Rows(offers, "sign_bytes")) {
    Object json = ObjectAt(*row, "offer");
    json.set("signature", offer_signature);
    const auto offer = RelayOfferFromJson(json);
    ASSERT_TRUE(offer) << offer.error().message;
    EXPECT_EQ(BytesToHex(RelayOfferSignedBytes(*offer)), row->getString("signed_bytes_hex").value_or(""));
    if (const auto value = row->getString("pay_to_value_hex")) {
      const ExtArea::Entry* entry = offer->ext.Find(kRelayPayToEntryType);
      ASSERT_NE(entry, nullptr);
      EXPECT_EQ(BytesToHex(entry->value), *value);
    }
  }
  for (const Object* row : Rows(offers, "records")) {
    RelayOffer read;
    EXPECT_TRUE(ReadSignedRelayOffer(ObjectAt(*row, "offer"), World().provider.typed_key_b64, &read).accepted())
        << row->getString("name").value_or("");
  }
  for (const Object* row : Rows(ObjectAt(file, "invite_revokes"), "cases")) {
    EXPECT_EQ(BytesToHex(BuildRelayInviteRevokeSignBytes(
                  row->getString("audience").value_or(""), row->getString("account_id").value_or(""),
                  row->getString("invitee_account_id").value_or(""), row->getIf<bool>("delete_mail").value_or(false),
                  row->getIf<int64_t>("timestamp").value_or(0))),
              row->getString("signed_bytes_hex").value_or(""));
  }
  for (const Object* row : Rows(ObjectAt(file, "pay_quote"), "cases")) {
    EXPECT_EQ(BytesToHex(BuildRelayPayQuoteSignBytes(row->getString("audience").value_or(""),
                                                     row->getString("public_key").value_or(""),
                                                     static_cast<uint64_t>(row->getIf<int64_t>("periods").value_or(0)),
                                                     row->getIf<int64_t>("timestamp").value_or(0))),
              row->getString("signed_bytes_hex").value_or(""));
  }
}

void ExpectEveryCaseReadsAsItSays(const Object& file) {
  for (const Object* row : Rows(ObjectAt(file, "invites"), "cases")) {
    EXPECT_EQ(Admit(ObjectAt(*row, "invite"), row->getString("invitee_account_id").value_or(""),
                    row->getIf<int64_t>("revoked_at").value_or(0), row->getIf<int64_t>("now_ms").value_or(0)),
              row->getString("verdict").value_or(""))
        << row->getString("name").value_or("");
  }
  const Object offers = ObjectAt(file, "offers");
  for (const Object* row : Rows(offers, "records")) {
    const RelayOffer offer = RelayOfferFromJson(ObjectAt(*row, "offer")).value();
    const auto payment = RelayOfferPayment(offer);
    EXPECT_EQ(static_cast<bool>(payment), row->getIf<bool>("payable").value_or(false))
        << row->getString("name").value_or("");
    EXPECT_EQ(RelayOfferIsPriced(offer), row->getIf<bool>("priced").value_or(false));
  }
  for (const Object* row : Rows(offers, "unreadable")) {
    EXPECT_FALSE(RelayOfferFromJson(ObjectAt(*row, "offer"))) << row->getString("name").value_or("");
  }
  for (const Object* row : Rows(offers, "offer_set")) {
    std::vector<Object> held;
    for (const Object* h : Rows(*row, "held")) {
      held.push_back(*h);
    }
    EXPECT_EQ(OfferSetName(SetVerdict(ObjectAt(*row, "offer"), held, Strings(*row, "known_networks"))),
              row->getString("verdict").value_or(""))
        << row->getString("name").value_or("");
  }
  for (const Object* row : Rows(file, "references")) {
    const auto bytes = ReadPayReference(row->getString("text").value_or(""));
    ASSERT_TRUE(bytes.has_value());
    EXPECT_EQ(BytesToHex(ByteVector(bytes->begin(), bytes->end())), row->getString("bytes_hex").value_or(""));
  }
  for (const std::string& text : Strings(file, "unreadable_references")) {
    EXPECT_FALSE(ReadPayReference(text)) << text;
  }
  for (const Object* row : Rows(file, "payment_requests")) {
    const PayRequestRead read = ReadPayRequest(row->getString("text").value_or(""), Strings(*row, "held_networks"));
    EXPECT_EQ(RequestVerdictName(read.verdict), row->getString("verdict").value_or(""))
        << row->getString("name").value_or("");
  }
  std::vector<std::pair<std::string, RelayOffer>> named;
  for (const Object* row : Rows(offers, "records")) {
    named.emplace_back(row->getString("name").value_or(""), RelayOfferFromJson(ObjectAt(*row, "offer")).value());
  }
  for (const Object* row : Rows(file, "quotes")) {
    RelayOffer offer;
    for (const auto& [name, o] : named) {
      if (name == row->getString("offer").value_or("")) {
        offer = o;
      }
    }
    const RelayPayQuote quote = RelayPayQuoteFromJson(ObjectAt(*row, "quote")).value();
    EXPECT_EQ(RelayPayQuoteMatchesOffer(quote, offer), row->getIf<bool>("matches").value_or(false))
        << row->getString("name").value_or("");
    const auto request = PayRequestForQuote(quote, offer);
    EXPECT_EQ(request ? PayRequestText(*request) : std::string(), row->getString("request").value_or(""))
        << row->getString("name").value_or("");
  }
}

TEST(NodeRelayVectorsTest, EveryFreshCaseReadsAsItSays) {
  const Object fresh = BuildVectors();
  ExpectEveryCaseReadsAsItSays(fresh);
  ExpectTheSignedBytesAreTheFields(fresh);
}

TEST(NodeRelayVectorsTest, TheCasesTheContractNames) {
  const Object fresh = BuildVectors();
  auto verdict_of = [&](const std::string& section, const std::string& key, const std::string& name) {
    const Object& parent = section.empty() ? fresh : ObjectAt(fresh, section);
    for (const Object* row : Rows(parent, key)) {
      if (row->getString("name").value_or("") == name) {
        return row->getString("verdict").value_or("");
      }
    }
    return std::string("missing");
  };
  EXPECT_EQ(verdict_of("offers", "offer_set", "older_priced_on_an_unknown_network"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "priced_on_a_network_the_relay_cannot_read"), "payment_unavailable");
  EXPECT_EQ(verdict_of("offers", "offer_set", "price_one_above_the_bound"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "priced_in_another_currency"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "newer_version"), "relay_upgrade_required");
  EXPECT_EQ(verdict_of("offers", "offer_set", "unknown_critical_entry"), "relay_upgrade_required");
  EXPECT_EQ(verdict_of("offers", "offer_set", "unknown_critical_entry_signature_fails"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "to_anyone"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "the_held_offer_again"), "already_held");
  EXPECT_EQ(verdict_of("offers", "offer_set", "the_held_terms_signed_again"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "newer_than_the_held_offer"), "taken");
  EXPECT_EQ(verdict_of("", "payment_requests", "unknown_key_ignored"), "accepted");
  EXPECT_EQ(verdict_of("", "payment_requests", "another_network"), "network_not_held");
  for (const Object* row : Rows(fresh, "quotes")) {
    const std::string name = row->getString("name").value_or("");
    if (name == "partly_seen") {
      const auto request = ReadPayRequest(row->getString("request").value_or(""), {kNetwork});
      ASSERT_EQ(request.verdict, PayRequestVerdict::kAccepted);
      EXPECT_EQ(request.request.amount, 3 * kPrice - 1000 - 2000) << "amount less received less seen";
      EXPECT_FALSE(ObjectAt(*row, "quote").contains("admitted_until")) << "not admitted: none written";
    }
    if (name == "fully_seen") {
      EXPECT_TRUE(row->isNull("request")) << "no request once received and seen reach amount";
      EXPECT_TRUE(ObjectAt(*row, "quote").contains("admitted_until"));
    }
  }
  for (const Object* row : Rows(fresh, "quotes")) {
    if (row->getString("name").value_or("") == "fully_received") {
      EXPECT_TRUE(row->getIf<bool>("matches").value_or(false));
      EXPECT_TRUE(row->isNull("request")) << "no request once received reaches amount";
    }
  }
}

TEST(NodeRelayVectorsTest, WriteAFreshFileWhenAsked) {
  if (!kFile.WriteRequested()) {
    GTEST_SKIP() << kFile.SkipReason();
  }
  ASSERT_TRUE(kFile.Write(BuildVectors()));
}

// Until pp-specs at the pinned tag has the file (it arrives with this format), the committed-file checks skip.
TEST(NodeRelayVectorsTest, TheCommittedFileIsWhatTheBuildersMakeAndReadsAsItSays) {
  if (!std::filesystem::exists(kFile.committed_path())) {
    GTEST_SKIP() << "not in pp-specs at its pinned tag yet: " << kFile.committed_path();
  }
  const Object file = kFile.Read();
  EXPECT_EQ(VectorFile::Text(WithoutKeys(file, kSigned)), VectorFile::Text(WithoutKeys(BuildVectors(), kSigned)))
      << kFile.RegenerateHint();
  ExpectEveryCaseReadsAsItSays(file);
  ExpectTheSignedBytesAreTheFields(file);
}

} // namespace
} // namespace pp::core
