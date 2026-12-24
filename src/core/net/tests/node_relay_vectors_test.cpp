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
#include "core/net/RelayStoreSignPayload.h"
#include "core/net/RelayStoreTransfer.h"
#include "core/net/RelaySignBytes.h"
#include "core/net/certificate/NodeRelayRecords.h"
#include "core/net/certificate/tests/ReceiptTestKeys.h"
#include "core/payment/codec/PayReference.h"
#include "core/payment/codec/PayRequest.h"
#include "core/people/DeviceFeatures.h"

#include "core/base/testing/VectorFile.h"
#include "core/crypto/blob/BlobId.h"
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <limits>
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
// Signed afresh on each build; an open's header carries its signature.
const std::set<std::string> kSigned = {"signature", "x_pp_store_open"};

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

std::vector<uint64_t> Indexes(const Object& row, const std::string& key) {
  std::vector<uint64_t> out;
  if (const pp::common::Array* items = row.getArray(key)) {
    for (const Value& item : items->elements) {
      out.push_back(pp::common::asNonNegInt(item).value_or(std::numeric_limits<uint64_t>::max()));
    }
  }
  return out;
}

Value IndexArray(const std::vector<uint64_t>& items) {
  std::vector<Value> out;
  for (const uint64_t item : items) {
    out.emplace_back(static_cast<int64_t>(item));
  }
  return Array(std::move(out));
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

struct OffersAnswerCase {
  std::string name;
  std::vector<Object> offers;
};

/**
 * `offers`' answers (NODE_RELAY_RECORDS.md § Giving a relay its offer, the answers): the first offer for each known
 * `who` is checked, and one that fails reads as no offer for that `who`; an unknown `who`, and a further offer for a
 * `who` already seen, are dropped.
 */
std::vector<OffersAnswerCase> OffersAnswerCases() {
  RelayOffer to_anyone = FreeOffer();
  to_anyone.who = RelayOfferWho::Anyone;
  const Object friends = SignedOffer(PricedOffer());
  const Object anyone = SignedOffer(to_anyone);
  const Object friends_later = SignedOffer(FreeOffer(kReceiptNowMs + kReceiptMinuteMs));
  const Object friends_failing = SignedOffer(PricedOffer(), World().other);
  const Object anyone_failing = SignedOffer(to_anyone, World().other);
  Object unknown_who = friends;
  unknown_who.set("who", "strangers");
  return {{"one_offer_per_who", {friends, anyone}},
          {"a_further_offer_for_a_who_already_seen", {friends, friends_later}},
          {"the_first_offer_fails_so_its_who_reads_as_none", {friends_failing, friends}},
          {"an_unknown_who_is_dropped", {unknown_who, friends}},
          {"a_failing_offer_leaves_the_other_who", {anyone_failing, friends}}};
}

Object OffersAnswerJson(const std::vector<Object>& offers) {
  std::vector<Value> items;
  for (const Object& offer : offers) {
    items.push_back(ObjectValue(offer));
  }
  Object answer;
  answer.set("schema_version", kRelayOffersSchemaVersion);
  answer.set("offers", Array(std::move(items)));
  return answer;
}

/** The positions in `offers` of what the app takes from their answer. */
std::vector<uint64_t> OffersTaken(const std::vector<Object>& offers) {
  const ReceiptWorld& w = World();
  const auto read =
      ReadRelayOffers(OffersAnswerJson(offers), w.relay_id, w.provider.account_id, w.provider.typed_key_b64);
  std::vector<uint64_t> taken;
  for (const RelayOffer& offer : read.value()) {
    for (size_t i = 0; i < offers.size(); ++i) {
      if (RelayOfferFromJson(offers[i]).valueOr(RelayOffer{}) == offer) {
        taken.push_back(i);
        break;
      }
    }
  }
  return taken;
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

/** What the relay enforces in the offer-set cases that give it limits (NODE_RELAY_RECORDS.md § What the relay says). */
RelayLimits TheRelaysLimits() {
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

struct OfferSetCase {
  std::string name;
  Object offer;
  std::vector<Object> held;
  std::vector<std::string> known_networks = {kNetwork};
  /** The relay's limits, when the case gives them (an offer above them is refused with them). */
  std::optional<RelayLimits> relay_limits;
  /** What the ledger says of a priced offer's `pay_to` once the relay's own checks pass: "confirms", "no_account", "unreachable". */
  std::string ledger = "confirms";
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
  // New with the store: the relay's limits, and the ledger's word on `pay_to` (read last).
  RelayOffer within = PricedOffer();
  within.retention_days = 7;
  within.max_records = 1000;
  within.max_bytes = 16777216;
  cases.push_back(
      {.name = "within_the_relays_limits", .offer = SignedOffer(within), .relay_limits = TheRelaysLimits()});
  RelayOffer above = within;
  above.max_bytes += 1;
  cases.push_back({.name = "above_the_relays_limits", .offer = SignedOffer(above), .relay_limits = TheRelaysLimits()});
  RelayOffer above_unknown = above;
  above_unknown.ext = WithRelayPayTo({}, {.network_id = "pp-othernet", .account = kPayToAccount}).value();
  cases.push_back({.name = "above_the_relays_limits_on_an_unknown_network",
                   .offer = SignedOffer(above_unknown),
                   .relay_limits = TheRelaysLimits()});
  cases.push_back({.name = "priced_to_an_account_that_does_not_exist",
                   .offer = SignedOffer(PricedOffer()),
                   .ledger = "no_account"});
  cases.push_back(
      {.name = "priced_when_no_ledger_node_answers", .offer = SignedOffer(PricedOffer()), .ledger = "unreachable"});
  cases.push_back(
      {.name = "free_when_no_ledger_node_answers", .offer = SignedOffer(FreeOffer()), .ledger = "unreachable"});
  return cases;
}

/** An offer-set's answer: its code (or taken / already_held), `body.reason`, and whether `body` holds the limits. */
struct SetAnswer {
  std::string verdict;
  std::string reason;
  bool limits = false;
};

SetAnswer SetVerdict(const Object& offer, const std::vector<Object>& held_json, const std::vector<std::string>& known,
                     const std::optional<RelayLimits>& relay_limits = std::nullopt,
                     const std::string& ledger = "confirms") {
  std::vector<RelayOffer> held;
  for (const Object& json : held_json) {
    held.push_back(RelayOfferFromJson(json).value());
  }
  std::optional<RelayMailboxLimits> enforced;
  if (relay_limits) {
    enforced = relay_limits->mailbox;
  }
  const RelayOfferSet set = ReceiveRelayOfferSet(offer, World().relay_id, World().provider.account_id,
                                                 World().provider.typed_key_b64, held, known, kReceiptNowMs, enforced);
  SetAnswer answer{.verdict = OfferSetName(set.verdict),
                   .reason = std::string(RelayPaymentUnavailableReasonName(set.payment_reason)),
                   .limits = set.above_limits};
  // The ledger is read last, only for a priced offer the relay's own checks took.
  if (set.verdict == RelayOfferSetVerdict::kTaken && RelayOfferIsPriced(set.offer) && ledger != "confirms") {
    answer.verdict = "payment_unavailable";
    answer.reason = std::string(
        RelayPaymentUnavailableReasonName(ledger == "no_account" ? RelayPaymentUnavailableReason::kNoAccount
                                                                 : RelayPaymentUnavailableReason::kLedgerUnreachable));
  }
  return answer;
}

// ---- The store ----

std::vector<uint8_t> BlobBytes(const uint64_t length) {
  std::vector<uint8_t> out(length);
  for (uint64_t k = 0; k < length; ++k) {
    out[k] = static_cast<uint8_t>(k % 251);
  }
  return out;
}

std::string HashHex(const BlobHash& hash) {
  return BytesToHex(ByteVector(hash.begin(), hash.end()));
}

std::string IdHex(const BlobId& id) {
  return BytesToHex(ByteVector(id.raw().begin(), id.raw().end()));
}

std::string CheckName(const BlobChunkCheck check) {
  switch (check) {
    case BlobChunkCheck::kOk:
      return "ok";
    case BlobChunkCheck::kUnknownScheme:
      return "unknown_scheme";
    case BlobChunkCheck::kIndexOutOfRange:
      return "index_out_of_range";
    case BlobChunkCheck::kWrongSize:
      return "wrong_size";
    case BlobChunkCheck::kWrongPathLength:
      return "wrong_path_length";
    case BlobChunkCheck::kMismatch:
      return "mismatch";
  }
  return "mismatch";
}

constexpr uint64_t kMiB = kBlobChunkBytes;

/** A refused proof: the chunk is the blob's bytes [from, from + length), with byte `flip` changed when set. */
struct ProofCase {
  std::string name;
  std::string id_hex;
  uint64_t byte_length = 0;
  uint64_t index = 0;
  uint64_t from = 0;
  uint64_t length = 0;
  std::vector<BlobHash> path;
};

std::vector<ProofCase> RefusedProofs() {
  const uint64_t length = 5 * kMiB;
  const BlobTree tree = BlobIdBuilder().Update(BlobBytes(length)).Finish();
  const std::string id = IdHex(tree.id());
  std::vector<ProofCase> cases;
  cases.push_back({.name = "chunk_one_byte_short",
                   .id_hex = id,
                   .byte_length = length,
                   .index = 2,
                   .from = 2 * kMiB,
                   .length = kMiB - 1,
                   .path = tree.ProofOf(2)});
  cases.push_back({.name = "index_past_the_end",
                   .id_hex = id,
                   .byte_length = length,
                   .index = 5,
                   .from = 4 * kMiB,
                   .length = kMiB,
                   .path = tree.ProofOf(4)});
  std::vector<BlobHash> changed = tree.ProofOf(2);
  changed[1][0] ^= 0x01;
  cases.push_back({.name = "one_hash_of_the_path_changed",
                   .id_hex = id,
                   .byte_length = length,
                   .index = 2,
                   .from = 2 * kMiB,
                   .length = kMiB,
                   .path = changed});
  std::vector<BlobHash> longer = tree.ProofOf(2);
  longer.push_back(longer.back());
  cases.push_back({.name = "path_one_hash_too_long",
                   .id_hex = id,
                   .byte_length = length,
                   .index = 2,
                   .from = 2 * kMiB,
                   .length = kMiB,
                   .path = longer});
  std::vector<BlobHash> shorter = tree.ProofOf(2);
  shorter.pop_back();
  cases.push_back({.name = "path_one_hash_too_short",
                   .id_hex = id,
                   .byte_length = length,
                   .index = 2,
                   .from = 2 * kMiB,
                   .length = kMiB,
                   .path = shorter});
  cases.push_back({.name = "another_chunks_bytes",
                   .id_hex = id,
                   .byte_length = length,
                   .index = 2,
                   .from = 3 * kMiB,
                   .length = kMiB,
                   .path = tree.ProofOf(2)});
  auto raw = tree.id().raw();
  raw[0] = 0x02;
  cases.push_back({.name = "an_unknown_scheme",
                   .id_hex = IdHex(*BlobId::FromRaw(raw)),
                   .byte_length = length,
                   .index = 2,
                   .from = 2 * kMiB,
                   .length = kMiB,
                   .path = tree.ProofOf(2)});
  return cases;
}

BlobChunkCheck CheckProofCase(const std::string& id_hex, const uint64_t byte_length, const uint64_t index,
                              const uint64_t from, const uint64_t length, const std::vector<std::string>& path_text) {
  const auto raw = pp::crypto::HexToBytes(id_hex);
  const auto id = raw ? BlobId::FromRaw(raw.value()) : std::nullopt;
  const auto path = ReadBlobProof(path_text);
  EXPECT_TRUE(id && path);
  const std::vector<uint8_t> blob = BlobBytes(from + length);
  return CheckBlobChunk(id.value_or(BlobId{}), byte_length, index,
                        std::span<const uint8_t>(blob).subspan(static_cast<size_t>(from), static_cast<size_t>(length)),
                        path.value_or(std::vector<BlobHash>{}));
}

Value TextArray(const std::vector<std::string>& items) {
  std::vector<Value> out;
  for (const std::string& item : items) {
    out.emplace_back(item);
  }
  return Array(std::move(out));
}

Object StoreSection() {
  const ReceiptWorld& w = World();
  Object section;
  section.set("chunk_bytes", static_cast<int64_t>(kBlobChunkBytes));
  section.set("byte_rule", "byte k of a vector blob is k mod 251");

  std::vector<Value> ids;
  for (const auto& [name, length] : std::vector<std::pair<std::string, uint64_t>>{{"empty", 0},
                                                                                  {"one_byte", 1},
                                                                                  {"one_mib", kMiB},
                                                                                  {"one_mib_and_one_byte", kMiB + 1},
                                                                                  {"three_mib", 3 * kMiB},
                                                                                  {"five_mib", 5 * kMiB}}) {
    const BlobTree tree = BlobIdBuilder().Update(BlobBytes(length)).Finish();
    std::vector<std::string> leaves;
    for (const BlobHash& leaf : tree.leaves()) {
      leaves.push_back(HashHex(leaf));
    }
    Object row;
    row.set("name", name);
    row.set("byte_length", static_cast<int64_t>(length));
    row.set("leaves_hex", TextArray(leaves));
    row.set("root_hex", HashHex(tree.root()));
    row.set("id_hex", IdHex(tree.id()));
    row.set("id", tree.id().ToString());
    ids.push_back(ObjectValue(row));
  }
  section.set("blob_ids", Array(std::move(ids)));

  const BlobTree five = BlobIdBuilder().Update(BlobBytes(5 * kMiB)).Finish();
  std::vector<Value> proofs;
  for (uint64_t index = 0; index < five.chunk_count(); ++index) {
    Object row;
    row.set("index", static_cast<int64_t>(index));
    row.set("leaf_hex", HashHex(five.leaves()[index]));
    row.set("path", TextArray(BlobProofText(five.ProofOf(index))));
    proofs.push_back(ObjectValue(row));
  }
  Object proof_section;
  proof_section.set("blob", "five_mib");
  proof_section.set("id", five.id().ToString());
  proof_section.set("cases", Array(std::move(proofs)));
  section.set("proofs", proof_section);

  std::vector<Value> refused;
  for (const ProofCase& c : RefusedProofs()) {
    const std::vector<std::string> path = BlobProofText(c.path);
    Object row;
    row.set("name", c.name);
    row.set("id_hex", c.id_hex);
    row.set("byte_length", static_cast<int64_t>(c.byte_length));
    row.set("index", static_cast<int64_t>(c.index));
    row.set("chunk_from", static_cast<int64_t>(c.from));
    row.set("chunk_length", static_cast<int64_t>(c.length));
    row.set("path", TextArray(path));
    row.set("verdict", CheckName(CheckProofCase(c.id_hex, c.byte_length, c.index, c.from, c.length, path)));
    refused.push_back(ObjectValue(row));
  }
  section.set("refused_proofs", Array(std::move(refused)));

  const std::string audience = w.relay_transport.peer_id;
  const std::string account = w.account.account_id;
  const BlobId id = five.id();
  std::vector<Value> rows;
  const auto add = [&](const std::string& name, const char* domain, Object fields, const ByteVector& bytes) {
    fields.set("name", name);
    fields.set("domain", std::string(domain));
    fields.set("audience", audience);
    fields.set("account_id", account);
    fields.set("timestamp", kReceiptNowMs);
    fields.set("signed_bytes_hex", BytesToHex(bytes));
    rows.push_back(ObjectValue(fields));
  };
  {
    Object f;
    f.set("blob_id", id.ToString());
    f.set("byte_length", static_cast<int64_t>(5 * kMiB));
    f.set("until", kReceiptNowMs + 30 * kReceiptDayMs);
    f.set("read", "accounts");
    add("hold", kRelayStoreHoldDomain, f,
        BuildStoreHoldSignBytes(audience, account, id, 5 * kMiB, kReceiptNowMs + 30 * kReceiptDayMs,
                                StoreRead::kAccounts, kReceiptNowMs));
    f.set("until", int64_t{0});
    f.set("read", "anyone");
    add("hold_with_no_end_for_anyone", kRelayStoreHoldDomain, f,
        BuildStoreHoldSignBytes(audience, account, id, 5 * kMiB, 0, StoreRead::kAnyone, kReceiptNowMs));
  }
  {
    Object f;
    f.set("blob_id", id.ToString());
    add("release", kRelayStoreReleaseDomain, f, BuildStoreReleaseSignBytes(audience, account, id, kReceiptNowMs));
    add("put", kRelayStorePutDomain, f, BuildStorePutSignBytes(audience, account, id, kReceiptNowMs));
    add("get", kRelayStoreGetDomain, f, BuildStoreGetSignBytes(audience, account, id, kReceiptNowMs));
  }
  {
    Object f;
    f.set("after", "");
    f.set("limit", int64_t{500});
    add("list_from_the_start", kRelayStoreListDomain, f,
        BuildStoreListSignBytes(audience, account, "", 500, kReceiptNowMs));
    f.set("after", id.ToString());
    f.set("limit", int64_t{20});
    add("list_after_a_blob", kRelayStoreListDomain, f,
        BuildStoreListSignBytes(audience, account, id.ToString(), 20, kReceiptNowMs));
  }
  section.set("sign_bytes", Array(std::move(rows)));

  // A chunk put's two headers over HTTPS (STORE.md § Over HTTPS): the put open, and the chunk's audit path.
  std::vector<Value> headers;
  const auto header_case = [&](const std::string& name, const std::string& blob, const BlobTree& tree,
                               const uint64_t chunk) {
    FixedRelayAudience relay(audience);
    const auto signed_open = SignRelayCommand(
        &relay, w.account.Signer(), kReceiptNowMs, [&](const std::string& peer, const pp::ExtArea& area) {
          return BuildStorePutSignBytes(peer, account, tree.id(), kReceiptNowMs, area);
        });
    Object open;
    open.set("account_id", account);
    open.set("blob_id", tree.id().ToString());
    PutSignedRelayCommand(open, signed_open.value());
    Object row;
    row.set("name", name);
    row.set("blob", blob);
    row.set("byte_length", static_cast<int64_t>(tree.byte_length()));
    row.set("chunk", static_cast<int64_t>(chunk));
    row.set("path", "/v1/store/blobs/" + tree.id().ToString() + "/chunks/" + std::to_string(chunk));
    row.set("open", open);
    row.set("x_pp_store_open", StoreOpenHeaderValue(open));
    row.set("x_pp_store_proof", StoreProofHeaderValue(tree.ProofOf(chunk)));
    headers.push_back(ObjectValue(row));
  };
  header_case("chunk_2_of_five", "five_mib", five, 2);
  header_case("the_last_chunk_of_five", "five_mib", five, 4);
  header_case("a_blob_of_one_chunk_sends_no_proof", "one_byte", BlobIdBuilder().Update(BlobBytes(1)).Finish(), 0);
  section.set("put_headers", Array(std::move(headers)));
  return section;
}

// ---- The end notice ----

constexpr uint64_t kGraceS = 2592000;

RelayEndNotice EndNotice(const int64_t issued_at = kReceiptNowMs, const std::optional<int64_t> ends_at = std::nullopt) {
  return RelayEndNotice{.provider = World().provider.account_id,
                        .relay_id = World().relay_id,
                        .issued_at = issued_at,
                        .ends_at = ends_at.value_or(issued_at + static_cast<int64_t>(kGraceS) * 1000)};
}

Object SignedEnd(const RelayEndNotice& notice, const SeededKey& key = World().provider) {
  return RelayEndNoticeToJson(SignRelayEndNotice(notice, key.Signer()).value());
}

std::string EndSetName(const RelayEndSetVerdict verdict) {
  switch (verdict) {
    case RelayEndSetVerdict::kTaken:
      return "taken";
    case RelayEndSetVerdict::kAlreadyHeld:
      return "already_held";
    case RelayEndSetVerdict::kRefused:
      return "invalid_request";
    case RelayEndSetVerdict::kUpgradeRequired:
      return "relay_upgrade_required";
  }
  return "invalid_request";
}

struct EndSetCase {
  std::string name;
  Object notice;
  std::optional<Object> held;
};

std::vector<EndSetCase> EndSetCases() {
  const ReceiptWorld& w = World();
  const Object held = SignedEnd(EndNotice());
  std::vector<EndSetCase> cases;
  cases.push_back({.name = "a_grace_period_ahead", .notice = SignedEnd(EndNotice())});
  cases.push_back(
      {.name = "one_ms_less_than_a_grace_period_ahead",
       .notice = SignedEnd(EndNotice(kReceiptNowMs, kReceiptNowMs + static_cast<int64_t>(kGraceS) * 1000 - 1))});
  cases.push_back({.name = "the_held_notice_again", .notice = held, .held = held});
  cases.push_back({.name = "the_held_notice_signed_again", .notice = SignedEnd(EndNotice()), .held = held});
  cases.push_back({.name = "a_later_withdrawal",
                   .notice = SignedEnd(EndNotice(kReceiptNowMs + kReceiptMinuteMs, 0)),
                   .held = held});
  cases.push_back({.name = "an_older_withdrawal",
                   .notice = SignedEnd(EndNotice(kReceiptNowMs - kReceiptMinuteMs, 0)),
                   .held = held});
  cases.push_back({.name = "issued_more_than_5_minutes_ahead",
                   .notice = SignedEnd(EndNotice(kReceiptNowMs + 5 * kReceiptMinuteMs + 1))});
  RelayEndNotice elsewhere = EndNotice();
  elsewhere.relay_id = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x09)).value();
  cases.push_back({.name = "another_relay", .notice = SignedEnd(elsewhere)});
  RelayEndNotice others = EndNotice();
  others.provider = w.other.account_id;
  cases.push_back({.name = "not_the_owners", .notice = SignedEnd(others, w.other)});
  cases.push_back({.name = "signed_by_another_key", .notice = SignedEnd(EndNotice(), w.other)});
  Object newer = SignedEnd(EndNotice());
  newer.set(kRelayEndVersionKey, int64_t{2});
  cases.push_back({.name = "newer_version", .notice = newer});
  RelayEndNotice critical = EndNotice();
  critical.ext = OneEntry(0x8042);
  cases.push_back({.name = "unknown_critical_entry", .notice = SignedEnd(critical)});
  return cases;
}

std::string EndSetVerdict(const Object& notice, const std::optional<Object>& held_json) {
  std::optional<RelayEndNotice> held;
  if (held_json) {
    held = RelayEndNoticeFromJson(*held_json).value();
  }
  return EndSetName(ReceiveRelayEndSet(notice, World().relay_id, World().provider.account_id,
                                       World().provider.typed_key_b64, held, kGraceS, kReceiptNowMs)
                        .verdict);
}

Object EndSection() {
  Object section;
  section.set("domain", std::string(kRelayEndDomain));
  section.set("grace_s", static_cast<int64_t>(kGraceS));
  std::vector<Value> sign_bytes;
  for (const auto& [name, notice] : std::vector<std::pair<std::string, RelayEndNotice>>{
           {"ends", EndNotice()}, {"withdrawn", EndNotice(kReceiptNowMs, 0)}}) {
    Object fields = RelayEndNoticeToJson(notice);
    fields.erase("signature");
    Object row;
    row.set("name", name);
    row.set("notice", fields);
    row.set("signed_bytes_hex", BytesToHex(RelayEndNoticeSignedBytes(notice)));
    sign_bytes.push_back(ObjectValue(row));
  }
  section.set("sign_bytes", Array(std::move(sign_bytes)));
  std::vector<Value> sets;
  for (const EndSetCase& c : EndSetCases()) {
    Object row;
    row.set("name", c.name);
    row.set("notice", c.notice);
    if (c.held) {
      row.set("held", *c.held);
    }
    row.set("verdict", EndSetVerdict(c.notice, c.held));
    sets.push_back(ObjectValue(row));
  }
  section.set("end_set", Array(std::move(sets)));
  return section;
}

// ---- device_features ----

struct FeaturesCase {
  std::string name;
  size_t devices = 0;
  ExtArea ext;
};

std::vector<FeaturesCase> FeaturesCases() {
  std::vector<FeaturesCase> cases;
  cases.push_back({.name = "every_device_has_both", .devices = 2, .ext = WithDeviceFeatures({}, {3, 3}).value()});
  cases.push_back({.name = "every_device_reads_files", .devices = 2, .ext = WithDeviceFeatures({}, {3, 1}).value()});
  cases.push_back({.name = "one_device_without", .devices = 2, .ext = WithDeviceFeatures({}, {3, 0}).value()});
  cases.push_back(
      {.name = "reserved_bits_ignored", .devices = 1, .ext = WithDeviceFeatures({}, {0xFFFFFFFC | 1}).value()});
  cases.push_back({.name = "count_not_the_cards_devices", .devices = 3, .ext = WithDeviceFeatures({}, {3, 3}).value()});
  cases.push_back({.name = "no_entry", .devices = 2, .ext = {}});
  return cases;
}

Value FeaturesOf(const size_t devices, const ExtArea& ext) {
  const auto each = ReadDeviceFeatures(ext, devices);
  if (!each) {
    return Value(pp::common::Null{});
  }
  std::vector<Value> out;
  for (const uint32_t f : *each) {
    out.emplace_back(static_cast<int64_t>(f));
  }
  return Array(std::move(out));
}

Object AccountHas(const size_t devices, const ExtArea& ext) {
  AccountCard card;
  card.devices.resize(devices);
  card.ext = ext;
  Object has;
  has.set("bit_0", AccountHasFeatures(card, kDeviceFeatureFileRefV2));
  has.set("bit_1", AccountHasFeatures(card, kDeviceFeatureFileAsk));
  return has;
}

Object FeaturesSection() {
  Object section;
  section.set("entry_type", int64_t{kDeviceFeaturesEntryType});
  std::vector<Value> rows;
  for (const FeaturesCase& c : FeaturesCases()) {
    Object row;
    row.set("name", c.name);
    row.set("device_count", static_cast<int64_t>(c.devices));
    row.set("ext_hex", BytesToHex(c.ext.EncodeEntries()));
    row.set("features", FeaturesOf(c.devices, c.ext));
    row.set("account_has", AccountHas(c.devices, c.ext));
    rows.push_back(ObjectValue(row));
  }
  section.set("cards", Array(std::move(rows)));
  return section;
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
  // PAYMENT.md § The payment request, its length: the JSON at 1536 bytes is taken, one byte more is refused.
  auto padded_to = [](const size_t size) {
    Object json = PayRequestToJson(TheRequest());
    const size_t bare = pp::common::DumpJson(json).size() + std::string(R"(,"pad":"")").size();
    json.set("pad", Value(std::string(size - bare, 'p')));
    return pp::common::DumpJson(json);
  };
  for (const auto& [name, json] : std::vector<std::pair<std::string, std::string>>{
           {"json_at_the_length_bound", padded_to(kMaxPayRequestJsonBytes)},
           {"json_one_byte_over_the_length_bound", padded_to(kMaxPayRequestJsonBytes + 1)}}) {
    cases.push_back({.name = name, .json = json, .text = RequestTextOfJson(json)});
  }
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
  root.set(
      "description",
      "The node relay's records (pp-specs contracts/relay/NODE_RELAY_RECORDS.md: invites, invite revokes, "
      "offers and their pay_to entry, offer-set, the end notice), the owner's calls (contracts/relay/OWNER_STATUS.md: "
      "owner-status, owner-members), paying a relay (contracts/relay/PAYMENT.md: "
      "relay-pay-quote, references, payment requests, quotes against an offer) and the store "
      "(contracts/relay/STORE.md: blob ids, chunk proofs, the store calls' signed bytes, a put's two "
      "headers over HTTPS, device_features). "
      "ML-DSA-65 keys from 32 bytes of the seed byte; signatures are hedged, so signed records are as written.");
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

  // The owner's status and members calls (signed calls at sign version 4, answered to the owner only).
  {
    Object section;
    section.set("domain", std::string(kRelayOwnerStatusDomain));
    Object row;
    row.set("name", "status");
    row.set("audience", w.relay_transport.peer_id);
    row.set("account_id", w.provider.account_id);
    row.set("timestamp", kReceiptNowMs);
    row.set("signed_bytes_hex", BytesToHex(BuildRelayOwnerStatusSignBytes(w.relay_transport.peer_id,
                                                                          w.provider.account_id, kReceiptNowMs)));
    section.set("cases", Array({ObjectValue(row)}));
    root.set("owner_status", section);
  }
  {
    Object section;
    section.set("domain", std::string(kRelayOwnerMembersDomain));
    std::vector<Value> rows;
    for (const auto& [name, after] :
         std::vector<std::pair<std::string, std::string>>{{"first_page", ""}, {"later_page", w.account.account_id}}) {
      Object row;
      row.set("name", name);
      row.set("audience", w.relay_transport.peer_id);
      row.set("account_id", w.provider.account_id);
      row.set("after", after);
      row.set("timestamp", kReceiptNowMs);
      row.set("signed_bytes_hex", BytesToHex(BuildRelayOwnerMembersSignBytes(
                                      w.relay_transport.peer_id, w.provider.account_id, after, kReceiptNowMs)));
      rows.push_back(ObjectValue(row));
    }
    section.set("cases", Array(std::move(rows)));
    root.set("owner_members", section);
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
      if (c.relay_limits) {
        row.set("relay_limits", RelayLimitsToJson(*c.relay_limits));
      }
      row.set("ledger", c.ledger);
      const SetAnswer answer = SetVerdict(c.offer, c.held, c.known_networks, c.relay_limits, c.ledger);
      row.set("verdict", answer.verdict);
      if (!answer.reason.empty()) {
        row.set("reason", answer.reason);
      }
      if (answer.limits) {
        Object body;
        body.set("limits", RelayLimitsToJson(*c.relay_limits));
        row.set("body", body);
      }
      sets.push_back(ObjectValue(row));
    }
    section.set("offer_set", Array(std::move(sets)));

    std::vector<Value> answers;
    for (const OffersAnswerCase& c : OffersAnswerCases()) {
      Object row;
      row.set("name", c.name);
      row.set("answer", OffersAnswerJson(c.offers));
      row.set("taken", IndexArray(OffersTaken(c.offers)));
      answers.push_back(ObjectValue(row));
    }
    section.set("answers", Array(std::move(answers)));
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

  root.set("store", StoreSection());
  root.set("end_notices", EndSection());
  root.set("device_features", FeaturesSection());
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
  for (const Object* row : Rows(ObjectAt(file, "owner_status"), "cases")) {
    EXPECT_EQ(BytesToHex(BuildRelayOwnerStatusSignBytes(row->getString("audience").value_or(""),
                                                        row->getString("account_id").value_or(""),
                                                        row->getIf<int64_t>("timestamp").value_or(0))),
              row->getString("signed_bytes_hex").value_or(""));
  }
  for (const Object* row : Rows(ObjectAt(file, "owner_members"), "cases")) {
    EXPECT_EQ(BytesToHex(BuildRelayOwnerMembersSignBytes(
                  row->getString("audience").value_or(""), row->getString("account_id").value_or(""),
                  row->getString("after").value_or(""), row->getIf<int64_t>("timestamp").value_or(0))),
              row->getString("signed_bytes_hex").value_or(""));
  }
  const Object ends = ObjectAt(file, "end_notices");
  const std::string end_signature = [&] {
    const std::vector<const Object*> all = Rows(ends, "end_set");
    return all.empty() ? std::string() : ObjectAt(*all.front(), "notice").getString("signature").value_or("");
  }();
  for (const Object* row : Rows(ends, "sign_bytes")) {
    Object json = ObjectAt(*row, "notice");
    json.set("signature", end_signature);
    const auto notice = RelayEndNoticeFromJson(json);
    ASSERT_TRUE(notice) << notice.error().message;
    EXPECT_EQ(BytesToHex(RelayEndNoticeSignedBytes(*notice)), row->getString("signed_bytes_hex").value_or(""));
  }
  for (const Object* row : Rows(ObjectAt(file, "store"), "sign_bytes")) {
    const std::string audience = row->getString("audience").value_or("");
    const std::string account = row->getString("account_id").value_or("");
    const int64_t timestamp = row->getIf<int64_t>("timestamp").value_or(0);
    const std::string domain = row->getString("domain").value_or("");
    ByteVector bytes;
    if (domain == kRelayStoreListDomain) {
      bytes = BuildStoreListSignBytes(audience, account, row->getString("after").value_or(""),
                                      static_cast<uint64_t>(row->getIf<int64_t>("limit").value_or(0)), timestamp);
    } else {
      const auto id = BlobId::Parse(row->getString("blob_id").value_or(""));
      ASSERT_TRUE(id.has_value());
      if (domain == kRelayStoreHoldDomain) {
        bytes = BuildStoreHoldSignBytes(
            audience, account, *id, static_cast<uint64_t>(row->getIf<int64_t>("byte_length").value_or(0)),
            row->getIf<int64_t>("until").value_or(0),
            row->getString("read").value_or("") == "anyone" ? StoreRead::kAnyone : StoreRead::kAccounts, timestamp);
      } else if (domain == kRelayStoreReleaseDomain) {
        bytes = BuildStoreReleaseSignBytes(audience, account, *id, timestamp);
      } else if (domain == kRelayStorePutDomain) {
        bytes = BuildStorePutSignBytes(audience, account, *id, timestamp);
      } else {
        bytes = BuildStoreGetSignBytes(audience, account, *id, timestamp);
      }
    }
    EXPECT_EQ(BytesToHex(bytes), row->getString("signed_bytes_hex").value_or(""))
        << row->getString("name").value_or("");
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
  for (const Object* row : Rows(ObjectAt(file, "store"), "put_headers")) {
    const std::string name = row->getString("name").value_or("");
    const Object open = ObjectAt(*row, "open");
    const auto decoded = Base64UrlDecode(row->getString("x_pp_store_open").value_or(""));
    ASSERT_TRUE(decoded) << name;
    EXPECT_EQ(std::string(decoded->begin(), decoded->end()), DumpJson(open)) << name << ": the open's JSON";
    const auto id = BlobId::Parse(open.getString("blob_id").value_or(""));
    ASSERT_TRUE(id) << name;
    EXPECT_EQ(row->getString("path"), "/v1/store/blobs/" + id->ToString() + "/chunks/" +
                                          std::to_string(row->getIf<int64_t>("chunk").value_or(-1)))
        << name << ": the path names the open's blob";
    const ByteVector bytes =
        BuildStorePutSignBytes(open.getString("audience").value_or(""), open.getString("account_id").value_or(""), *id,
                               open.getIf<int64_t>("timestamp").value_or(0));
    const TypedRead key =
        ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, World().account.typed_key_b64, "key");
    const TypedRead signature =
        ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, open.getString("signature").value_or(""), "signature");
    EXPECT_TRUE(VerifyTyped(key, bytes, signature)) << name << ": the open is signed as a put";
    const std::string proof_text = row->getString("x_pp_store_proof").value_or("");
    std::vector<std::string> proof;
    for (size_t from = 0; !proof_text.empty() && from <= proof_text.size();) {
      const size_t dot = std::min(proof_text.find('.', from), proof_text.size());
      proof.push_back(proof_text.substr(from, dot - from));
      from = dot + 1;
    }
    const auto path = ReadBlobProof(proof);
    ASSERT_TRUE(path) << name;
    const uint64_t chunk = static_cast<uint64_t>(row->getIf<int64_t>("chunk").value_or(0));
    const uint64_t length = static_cast<uint64_t>(row->getIf<int64_t>("byte_length").value_or(0));
    const std::vector<uint8_t> blob = BlobBytes(length);
    const auto from = static_cast<std::ptrdiff_t>(chunk * kBlobChunkBytes);
    const std::vector<uint8_t> bytes_of_chunk(
        blob.begin() + from, blob.begin() + from + static_cast<std::ptrdiff_t>(BlobChunkSize(length, chunk)));
    EXPECT_EQ(CheckBlobChunk(*id, length, chunk, bytes_of_chunk, *path), BlobChunkCheck::kOk)
        << name << ": the proof header is the chunk's audit path";
  }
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
    std::optional<RelayLimits> relay_limits;
    if (const Object* limits = row->getObject("relay_limits")) {
      relay_limits = RelayLimitsFromJson(*limits).value();
    }
    const SetAnswer answer = SetVerdict(ObjectAt(*row, "offer"), held, Strings(*row, "known_networks"), relay_limits,
                                        row->getString("ledger").value_or("confirms"));
    EXPECT_EQ(answer.verdict, row->getString("verdict").value_or("")) << row->getString("name").value_or("");
    EXPECT_EQ(answer.reason, row->getString("reason").value_or("")) << row->getString("name").value_or("");
    EXPECT_EQ(answer.limits, row->getObject("body") != nullptr) << row->getString("name").value_or("");
  }
  for (const Object* row : Rows(offers, "answers")) {
    const Object answer = ObjectAt(*row, "answer");
    std::vector<Object> listed;
    for (const Object* offer : Rows(answer, "offers")) {
      listed.push_back(*offer);
    }
    EXPECT_EQ(OffersTaken(listed), Indexes(*row, "taken")) << row->getString("name").value_or("");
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
  const Object store = ObjectAt(file, "store");
  for (const Object* row : Rows(store, "blob_ids")) {
    const uint64_t length = static_cast<uint64_t>(row->getIf<int64_t>("byte_length").value_or(-1));
    const BlobTree tree = BlobIdBuilder().Update(BlobBytes(length)).Finish();
    std::vector<std::string> leaves;
    for (const BlobHash& leaf : tree.leaves()) {
      leaves.push_back(HashHex(leaf));
    }
    EXPECT_EQ(leaves, Strings(*row, "leaves_hex"));
    EXPECT_EQ(HashHex(tree.root()), row->getString("root_hex").value_or(""));
    EXPECT_EQ(IdHex(tree.id()), row->getString("id_hex").value_or(""));
    EXPECT_EQ(BlobId::Parse(row->getString("id").value_or("")), tree.id()) << row->getString("name").value_or("");
  }
  const Object proofs = ObjectAt(store, "proofs");
  const auto five = BlobId::Parse(proofs.getString("id").value_or(""));
  ASSERT_TRUE(five.has_value());
  const std::vector<uint8_t> five_bytes = BlobBytes(5 * kMiB);
  for (const Object* row : Rows(proofs, "cases")) {
    const uint64_t index = static_cast<uint64_t>(row->getIf<int64_t>("index").value_or(-1));
    const auto chunk = std::span<const uint8_t>(five_bytes).subspan(static_cast<size_t>(index * kMiB), kMiB);
    EXPECT_EQ(HashHex(BlobLeafHash(chunk)), row->getString("leaf_hex").value_or(""));
    EXPECT_EQ(CheckBlobChunk(*five, 5 * kMiB, index, chunk, ReadBlobProof(Strings(*row, "path")).value()),
              BlobChunkCheck::kOk)
        << index;
  }
  for (const Object* row : Rows(store, "refused_proofs")) {
    const auto u64 = [&](const char* key) { return static_cast<uint64_t>(row->getIf<int64_t>(key).value_or(0)); };
    EXPECT_EQ(CheckName(CheckProofCase(row->getString("id_hex").value_or(""), u64("byte_length"), u64("index"),
                                       u64("chunk_from"), u64("chunk_length"), Strings(*row, "path"))),
              row->getString("verdict").value_or(""))
        << row->getString("name").value_or("");
  }
  for (const Object* row : Rows(ObjectAt(file, "end_notices"), "end_set")) {
    std::optional<Object> held;
    if (const Object* h = row->getObject("held")) {
      held = *h;
    }
    EXPECT_EQ(EndSetVerdict(ObjectAt(*row, "notice"), held), row->getString("verdict").value_or(""))
        << row->getString("name").value_or("");
  }
  for (const Object* row : Rows(ObjectAt(file, "device_features"), "cards")) {
    const auto raw = pp::crypto::HexToBytes(row->getString("ext_hex").value_or(""));
    ASSERT_TRUE(raw);
    const ExtArea ext = ExtArea::DecodeEntries(raw.value()).value();
    const size_t devices = static_cast<size_t>(row->getIf<int64_t>("device_count").value_or(0));
    EXPECT_EQ(pp::common::DumpJson(FeaturesOf(devices, ext)),
              pp::common::DumpJson(row->getArray("features") != nullptr
                                       ? Value(std::make_shared<pp::common::Array>(*row->getArray("features")))
                                       : Value(pp::common::Null{})))
        << row->getString("name").value_or("");
    EXPECT_EQ(AccountHas(devices, ext), ObjectAt(*row, "account_has")) << row->getString("name").value_or("");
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
  EXPECT_EQ(verdict_of("offers", "offer_set", "not_the_owners"), "invalid_request") << "a published verdict stays";
  EXPECT_EQ(verdict_of("offers", "offer_set", "signed_by_another_key"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "the_held_offer_again"), "already_held");
  EXPECT_EQ(verdict_of("offers", "offer_set", "the_held_terms_signed_again"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "newer_than_the_held_offer"), "taken");
  EXPECT_EQ(verdict_of("offers", "offer_set", "within_the_relays_limits"), "taken");
  EXPECT_EQ(verdict_of("offers", "offer_set", "above_the_relays_limits"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "above_the_relays_limits_on_an_unknown_network"), "invalid_request");
  EXPECT_EQ(verdict_of("offers", "offer_set", "priced_to_an_account_that_does_not_exist"), "payment_unavailable");
  EXPECT_EQ(verdict_of("offers", "offer_set", "priced_when_no_ledger_node_answers"), "payment_unavailable");
  EXPECT_EQ(verdict_of("offers", "offer_set", "free_when_no_ledger_node_answers"), "taken");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "a_grace_period_ahead"), "taken");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "one_ms_less_than_a_grace_period_ahead"), "invalid_request");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "the_held_notice_again"), "already_held");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "the_held_notice_signed_again"), "invalid_request");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "a_later_withdrawal"), "taken");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "newer_version"), "relay_upgrade_required");
  EXPECT_EQ(verdict_of("end_notices", "end_set", "not_the_owners"), "invalid_request") << "a published verdict stays";
  EXPECT_EQ(verdict_of("end_notices", "end_set", "unknown_critical_entry"), "relay_upgrade_required");
  EXPECT_EQ(verdict_of("store", "refused_proofs", "chunk_one_byte_short"), "wrong_size");
  EXPECT_EQ(verdict_of("store", "refused_proofs", "index_past_the_end"), "index_out_of_range");
  EXPECT_EQ(verdict_of("store", "refused_proofs", "one_hash_of_the_path_changed"), "mismatch");
  EXPECT_EQ(verdict_of("store", "refused_proofs", "path_one_hash_too_long"), "wrong_path_length");
  EXPECT_EQ(verdict_of("store", "refused_proofs", "path_one_hash_too_short"), "wrong_path_length");
  EXPECT_EQ(verdict_of("store", "refused_proofs", "an_unknown_scheme"), "unknown_scheme");
  EXPECT_EQ(verdict_of("", "payment_requests", "unknown_key_ignored"), "accepted");
  EXPECT_EQ(verdict_of("", "payment_requests", "another_network"), "network_not_held");
  EXPECT_EQ(verdict_of("", "payment_requests", "json_at_the_length_bound"), "accepted");
  EXPECT_EQ(verdict_of("", "payment_requests", "json_one_byte_over_the_length_bound"), "malformed");
  auto taken_of = [&](const std::string& name) {
    for (const Object* row : Rows(ObjectAt(fresh, "offers"), "answers")) {
      if (row->getString("name").value_or("") == name) {
        return Indexes(*row, "taken");
      }
    }
    return std::vector<uint64_t>{99};
  };
  EXPECT_EQ(taken_of("one_offer_per_who"), (std::vector<uint64_t>{0, 1}));
  EXPECT_EQ(taken_of("a_further_offer_for_a_who_already_seen"), (std::vector<uint64_t>{0}));
  EXPECT_EQ(taken_of("the_first_offer_fails_so_its_who_reads_as_none"), (std::vector<uint64_t>{}));
  EXPECT_EQ(taken_of("an_unknown_who_is_dropped"), (std::vector<uint64_t>{1}));
  EXPECT_EQ(taken_of("a_failing_offer_leaves_the_other_who"), (std::vector<uint64_t>{1}));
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
