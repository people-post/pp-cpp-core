#include "core/net/RelayPayment.h"
#include "core/net/RelayOfferMarks.h"

#include "core/net/RegistrationSignPayload.h"
#include "core/payment/codec/PayReference.h"

#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <algorithm>
#include <limits>
#include <optional>
#include <utility>

namespace pp::core {

namespace {

bool IsOk(const RelayAnswer& answer) {
  return answer.status >= 200 && answer.status < 300;
}

std::optional<RelayPayState> StateOf(const std::string& name) {
  for (const RelayPayState state : {RelayPayState::kFree, RelayPayState::kNone, RelayPayState::kPending,
                                    RelayPayState::kCredited, RelayPayState::kExpired}) {
    if (RelayPayStateName(state) == name) {
      return state;
    }
  }
  return std::nullopt;
}

std::optional<uint64_t> DecimalField(const Object& json, const std::string& key) {
  const std::optional<std::string> text = json.getString(key);
  return text ? ReadPayDecimal(*text) : std::nullopt;
}

/** A version field: missing or below 1 refused, above `current` NewerFormat. */
Roe<void> CheckSchemaVersion(const Object& json, const int64_t current, const std::string& what) {
  const std::optional<int64_t> version = json.getIf<int64_t>("schema_version");
  if (!version || *version < 1) {
    return Error(what + ": no schema_version");
  }
  if (*version > current) {
    return AppError::NewerFormat(what + " schema_version " + std::to_string(*version) + ": made by a newer relay");
  }
  return {};
}

Error Refused(const std::string& call, const RelayAnswer& answer) {
  return Error("relay payment: " + call + " refused (" + std::to_string(answer.status) + " " +
               RelayRefusalCode(answer.body) + ")");
}

} // namespace

std::string_view RelayPayStateName(const RelayPayState state) {
  switch (state) {
    case RelayPayState::kFree:
      return "free";
    case RelayPayState::kNone:
      return "none";
    case RelayPayState::kPending:
      return "pending";
    case RelayPayState::kCredited:
      return "credited";
    case RelayPayState::kExpired:
      return "expired";
  }
  return "none";
}

std::optional<Error> RelayAccountPaymentRefusal(const long status, const std::string& body) {
  if (status != 402 || RelayRefusalCode(body) != kPaymentRequiredCode) {
    return std::nullopt;
  }
  return AppError::Network(Err::Network::PaymentRequired,
                           "Relay refused: this account has no paid time there (payment_required)");
}

Roe<RelayPayQuote> RelayPayQuoteFromJson(const Object& json) {
  if (auto version = CheckSchemaVersion(json, kRelayPayQuoteSchemaVersion, "pay quote"); !version) {
    return version.error();
  }
  const std::optional<RelayPayState> state = StateOf(json.getString("state").value_or(""));
  const std::optional<int64_t> paid_until = json.getIf<int64_t>("paid_until");
  if (!state || !paid_until || *paid_until < 0) {
    return Error("pay quote: no state or paid_until");
  }
  RelayPayQuote quote{.state = *state, .paid_until = *paid_until};
  if (!quote.HasQuote()) {
    return quote;
  }
  quote.network = json.getString("network").value_or("");
  const auto pay_to = DecimalField(json, "pay_to");
  const auto amount = DecimalField(json, "amount");
  const auto received = DecimalField(json, "received");
  const auto periods = json.getIf<int64_t>("periods");
  quote.reference = json.getString("reference").value_or("");
  const auto expires_at = json.getIf<int64_t>("expires_at");
  if (!IsPayNetworkId(quote.network) || !pay_to || !amount || !received || !periods || *periods < 1 ||
      static_cast<uint64_t>(*periods) > kMaxRelayPayPeriods || !IsPayReference(quote.reference) || !expires_at ||
      *expires_at <= 0) {
    return Error("pay quote: the quote's fields are malformed");
  }
  quote.pay_to = *pay_to;
  quote.amount = *amount;
  quote.received = *received;
  quote.periods = static_cast<uint64_t>(*periods);
  quote.expires_at = *expires_at;
  if (quote.state == RelayPayState::kPending || quote.state == RelayPayState::kExpired) {
    // What is in a block but not final, and the admission on it: only these quotes carry them.
    if (json.contains("seen")) {
      const auto seen = DecimalField(json, "seen");
      if (!seen) {
        return Error("pay quote: seen is malformed");
      }
      quote.seen = *seen;
    }
    if (json.contains("admitted_until")) {
      const auto admitted_until = json.getIf<int64_t>("admitted_until");
      if (!admitted_until || *admitted_until <= 0) {
        return Error("pay quote: admitted_until is malformed");
      }
      quote.admitted_until = *admitted_until;
    }
  }
  return quote;
}

Object RelayPayQuoteToJson(const RelayPayQuote& quote) {
  Object json;
  json.set("schema_version", kRelayPayQuoteSchemaVersion);
  json.set("state", std::string(RelayPayStateName(quote.state)));
  json.set("paid_until", quote.paid_until);
  if (!quote.HasQuote()) {
    return json;
  }
  json.set("network", quote.network);
  json.set("pay_to", PayDecimal(quote.pay_to));
  json.set("amount", PayDecimal(quote.amount));
  json.set("received", PayDecimal(quote.received));
  json.set("periods", static_cast<int64_t>(quote.periods));
  json.set("reference", quote.reference);
  json.set("expires_at", quote.expires_at);
  if (quote.state == RelayPayState::kPending || quote.state == RelayPayState::kExpired) {
    if (quote.seen > 0) {
      json.set("seen", PayDecimal(quote.seen));
    }
    if (quote.admitted_until > 0) {
      json.set("admitted_until", quote.admitted_until);
    }
  }
  return json;
}

bool RelayPayQuoteMatchesOffer(const RelayPayQuote& quote, const RelayOffer& offer) {
  if (!quote.HasQuote()) {
    return false;
  }
  const auto payment = RelayOfferPayment(offer);
  if (!payment || quote.network != payment->network_id || quote.pay_to != payment->account) {
    return false;
  }
  // The price bound keeps 12 periods inside a u64; checked again, as a quote's periods come from the relay.
  if (quote.periods == 0 || quote.periods > kMaxRelayPayPeriods ||
      offer.price_minor > std::numeric_limits<uint64_t>::max() / quote.periods) {
    return false;
  }
  return quote.amount == quote.periods * offer.price_minor;
}

Roe<PayRequest> PayRequestForQuote(const RelayPayQuote& quote, const RelayOffer& offer) {
  if (quote.state != RelayPayState::kPending) {
    return Error("pay quote: not pending (" + std::string(RelayPayStateName(quote.state)) + ")");
  }
  if (!RelayPayQuoteMatchesOffer(quote, offer)) {
    return Error("pay quote: does not match the relay's offer");
  }
  // received and seen are the relay's numbers: compared without adding, so no sum can wrap.
  if (quote.received >= quote.amount || quote.seen >= quote.amount - quote.received) {
    return Error("pay quote: paid in full, counted or seen");
  }
  return PayRequest{.network = quote.network,
                    .pay_to = quote.pay_to,
                    .amount = quote.amount - quote.received - quote.seen,
                    .reference = quote.reference,
                    .expires_at = quote.expires_at};
}

Roe<std::vector<RelayOffer>> ReadRelayOffers(const Object& json, const RelayId& relay_id, const std::string& owner,
                                             const std::string& owner_key_b64) {
  if (auto version = CheckSchemaVersion(json, kRelayOffersSchemaVersion, "offers"); !version) {
    return version.error();
  }
  const Array* items = json.getArray("offers");
  if (items == nullptr) {
    return Error("offers: no offers list");
  }
  // NODE_RELAY_RECORDS.md § Giving a relay its offer, the answers: the first entry for each known `who` is checked; an
  // entry whose `who` is not a known name, and a later one for a `who` already seen, are dropped unchecked. A list that
  // keeps the contract's one per `who` reads the same, and no list costs more than one signature check per known `who`.
  std::vector<RelayOffer> offers;
  std::vector<RelayOfferWho> seen_who;
  for (const pp::common::Value& item : items->elements) {
    const Object* object = pp::common::asObject(item);
    if (object == nullptr) {
      continue; // reads as no offer
    }
    const std::string who_name = object->getString("who").value_or("");
    std::optional<RelayOfferWho> who;
    for (const RelayOfferWho known : {RelayOfferWho::Friends, RelayOfferWho::Anyone}) {
      if (who_name == RelayOfferWhoName(known)) {
        who = known;
      }
    }
    if (!who || std::find(seen_who.begin(), seen_who.end(), *who) != seen_who.end()) {
      continue;
    }
    seen_who.push_back(*who);
    RelayOffer offer;
    if (!ReadSignedRelayOffer(*object, owner_key_b64, &offer).accepted() || offer.relay_id != relay_id ||
        offer.provider != owner) {
      continue; // reads as no offer
    }
    offers.push_back(std::move(offer));
  }
  return offers;
}

Object RelayOffersToJson(const std::vector<RelayOffer>& offers) {
  Object json;
  json.set("schema_version", kRelayOffersSchemaVersion);
  std::vector<pp::common::Value> items;
  items.reserve(offers.size());
  for (const RelayOffer& offer : offers) {
    items.push_back(pp::common::ObjectValue(RelayOfferToJson(offer)));
  }
  json.set("offers", Object::array(std::move(items)));
  return json;
}

Roe<RelayOffersAnswer> ReadRelayOffersAnswer(const Object& json, const RelayId& relay_id, const std::string& owner,
                                             const std::string& owner_key_b64) {
  auto offers = ReadRelayOffers(json, relay_id, owner, owner_key_b64);
  if (!offers) {
    return offers.error();
  }
  RelayOffersAnswer answer{.offers = std::move(offers.value())};
  if (const Array* networks = json.getArray("payment_networks")) {
    for (const pp::common::Value& item : networks->elements) {
      const auto* network = std::get_if<std::string>(&item);
      if (network != nullptr && IsPayNetworkId(*network) &&
          std::find(answer.payment_networks.begin(), answer.payment_networks.end(), *network) ==
              answer.payment_networks.end()) {
        answer.payment_networks.push_back(*network);
      }
    }
  }
  if (const Object* limits = json.getObject("limits")) {
    if (auto read = RelayLimitsFromJson(*limits)) {
      answer.limits = std::move(read.value());
    }
  }
  if (const Object* end = json.getObject("end")) {
    RelayEndNotice notice;
    if (ReadSignedRelayEndNotice(*end, owner_key_b64, &notice).accepted() && notice.relay_id == relay_id &&
        notice.provider == owner) {
      answer.end = std::move(notice);
    }
  }
  return answer;
}

namespace {

// An owner's newer offer replaces its older one (NODE_RELAY_RECORDS.md § Giving a relay its offer): one older than the
// newest seen is not its present terms. It is told apart from no offer, which is free.
void TakeAgainstMarks(RelayOffersAnswer& answer, const RelayId& relay_id, RelayOfferMarks& marks) {
  std::vector<RelayOffer> taken;
  for (RelayOffer& offer : answer.offers) {
    if (const auto newest = marks.Newest(relay_id, offer.who); newest && offer.issued_at < *newest) {
      answer.older_than_seen.push_back(offer.who);
    } else {
      taken.push_back(std::move(offer));
    }
  }
  answer.offers = std::move(taken);
  marks.Note(answer.offers);
}

} // namespace

Roe<RelayOffersAnswer> ReadRelayOffersAnswer(const Object& json, const RelayId& relay_id, const std::string& owner,
                                             const std::string& owner_key_b64, RelayOfferMarks& marks) {
  auto answer = ReadRelayOffersAnswer(json, relay_id, owner, owner_key_b64);
  if (!answer) {
    return answer.error();
  }
  TakeAgainstMarks(*answer, relay_id, marks);
  return answer;
}

Object RelayOffersAnswerToJson(const RelayOffersAnswer& answer) {
  Object json = RelayOffersToJson(answer.offers);
  std::vector<pp::common::Value> networks;
  for (const std::string& network : answer.payment_networks) {
    networks.emplace_back(network);
  }
  json.set("payment_networks", Object::array(std::move(networks)));
  if (answer.limits) {
    json.set("limits", RelayLimitsToJson(*answer.limits));
  }
  if (answer.end) {
    json.set("end", RelayEndNoticeToJson(*answer.end));
  }
  return json;
}

RelayPaymentClient::RelayPaymentClient(std::shared_ptr<IRelayTransport> transport,
                                       std::shared_ptr<IRelayAudience> audience)
    : transport_(std::move(transport)), audience_(std::move(audience)) {}

Roe<std::vector<RelayOffer>> RelayPaymentClient::Offers(const RelayId& relay_id, const std::string& owner,
                                                        const std::string& owner_key_b64) {
  auto answer = OffersAnswer(relay_id, owner, owner_key_b64);
  if (!answer) {
    return answer.error();
  }
  return std::move(answer->offers);
}

Roe<RelayOffersAnswer> RelayPaymentClient::OffersAnswer(const RelayId& relay_id, const std::string& owner,
                                                        const std::string& owner_key_b64) {
  if (transport_ == nullptr) {
    return Error("relay payment: no transport");
  }
  const auto answer = transport_->Call(relay_op::kOffers, Object{});
  if (!answer) {
    return answer.error();
  }
  if (!IsOk(*answer)) {
    return Refused("offers", *answer);
  }
  const auto root = TryParseObject(answer->body);
  if (!root) {
    return Error("relay payment: the offers answer is not a JSON object");
  }
  return ReadRelayOffersAnswer(*root, relay_id, owner, owner_key_b64);
}

Roe<RelayOffersAnswer> RelayPaymentClient::OffersAnswer(const RelayId& relay_id, const std::string& owner,
                                                        const std::string& owner_key_b64, RelayOfferMarks& marks) {
  auto answer = OffersAnswer(relay_id, owner, owner_key_b64);
  if (!answer) {
    return answer.error();
  }
  TakeAgainstMarks(*answer, relay_id, marks);
  return answer;
}

Roe<RelayOfferSetResult> RelayPaymentClient::OfferSet(const RelayOffer& offer) {
  if (transport_ == nullptr) {
    return Error("relay payment: no transport");
  }
  const auto answer = transport_->Call(relay_op::kOfferSet, RelayOfferToJson(offer));
  if (!answer) {
    return answer.error();
  }
  if (IsOk(*answer)) {
    return RelayOfferSetResult{.outcome = RelayOfferSetOutcome::kTaken};
  }
  const std::string code = RelayRefusalCode(answer->body);
  const Object body = TryParseObject(answer->body).value_or(Object{});
  if (code == kInvalidRequestCode) {
    RelayOfferSetResult result{.outcome = RelayOfferSetOutcome::kRefused};
    if (const Object* limits = body.getObject("limits")) {
      if (auto read = RelayLimitsFromJson(*limits)) {
        result.limits = std::move(read.value());
      }
    }
    return result;
  }
  if (code == kPaymentUnavailableCode) {
    return RelayOfferSetResult{
        .outcome = RelayOfferSetOutcome::kPaymentUnavailable,
        .payment_reason = RelayPaymentUnavailableReasonOf(body.getString("reason").value_or(""))};
  }
  if (auto typed = NoteRelayRefusal(audience_.get(), answer->status, answer->body)) {
    return *typed;
  }
  return Refused("offer-set", *answer);
}

Roe<RelayOfferSetOutcome> RelayPaymentClient::SetOffer(const RelayOffer& offer) {
  auto result = OfferSet(offer);
  if (!result) {
    return result.error();
  }
  return result->outcome;
}

Roe<RelayEndSetOutcome> RelayPaymentClient::SetEnd(const RelayEndNotice& notice) {
  if (transport_ == nullptr) {
    return Error("relay payment: no transport");
  }
  const auto answer = transport_->Call(relay_op::kEndSet, RelayEndNoticeToJson(notice));
  if (!answer) {
    return answer.error();
  }
  if (IsOk(*answer)) {
    return RelayEndSetOutcome::kTaken;
  }
  if (RelayRefusalCode(answer->body) == kInvalidRequestCode) {
    return RelayEndSetOutcome::kRefused;
  }
  if (auto typed = NoteRelayRefusal(audience_.get(), answer->status, answer->body)) {
    return *typed;
  }
  return Refused("end-set", *answer);
}

Roe<RelayPayQuoteResult> RelayPaymentClient::Quote(const std::string& public_key_b64, const uint64_t periods,
                                                   const std::optional<Object>& invite, const RelayAuthSigner& sign,
                                                   const int64_t timestamp, const pp::ExtArea& ext) {
  if (periods > kMaxRelayPayPeriods) {
    return Error("relay payment: a quote buys 1 to 12 periods");
  }
  if (transport_ == nullptr) {
    return Error("relay payment: no transport");
  }
  auto signed_call = SignRelayCommand(
      audience_.get(), sign, timestamp,
      [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildRelayPayQuoteSignBytes(audience, public_key_b64, periods, timestamp, area);
      },
      ext);
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("public_key", public_key_b64);
  body.set("periods", static_cast<int64_t>(periods));
  if (invite) {
    body.set("invite", *invite);
  }
  PutSignedRelayCommand(body, *signed_call);
  const auto answer = transport_->Call(relay_op::kPayQuote, body);
  if (!answer) {
    return answer.error();
  }
  // The owner revoked this account: every answer to it says so beside its own fields (NODE_RELAY_RECORDS.md
  // § Membership).
  const Object answered = TryParseObject(answer->body).value_or(Object{});
  const RelayMembership membership = RelayMembershipOf(answered);
  if (IsOk(*answer)) {
    const auto root = TryParseObject(answer->body);
    if (!root) {
      return Error("relay payment: the quote answer is not a JSON object");
    }
    auto quote = RelayPayQuoteFromJson(*root);
    if (!quote) {
      return quote.error();
    }
    return RelayPayQuoteResult{
        .outcome = RelayPayQuoteOutcome::kAnswered, .quote = std::move(quote.value()), .membership = membership};
  }
  const std::string code = RelayRefusalCode(answer->body);
  if (code == kInviteRequiredCode) {
    return RelayPayQuoteResult{.outcome = RelayPayQuoteOutcome::kInviteRequired, .membership = membership};
  }
  if (code == kPaymentUnavailableCode) {
    return RelayPayQuoteResult{
        .outcome = RelayPayQuoteOutcome::kPaymentUnavailable,
        .payment_reason = RelayPaymentUnavailableReasonOf(answered.getString("reason").value_or("")),
        .membership = membership};
  }
  if (code == kBusyCode) {
    return RelayPayQuoteResult{.outcome = RelayPayQuoteOutcome::kBusy, .membership = membership};
  }
  if (auto typed = NoteRelayRefusal(audience_.get(), answer->status, answer->body)) {
    return *typed;
  }
  return Refused("pay-quote", *answer);
}

Roe<RelayPayQuoteResult> RelayPaymentClient::QuoteStatus(const std::string& public_key_b64,
                                                         const std::optional<Object>& invite,
                                                         const RelayAuthSigner& sign, const int64_t timestamp) {
  return Quote(public_key_b64, 0, invite, sign, timestamp);
}

} // namespace pp::core
