#pragma once

#include "core/net/RelayAudience.h"
#include "core/net/RelayTransport.h"
#include "core/net/certificate/NodeRelayRecords.h"
#include "core/net/certificate/RelayLimits.h"
#include "core/payment/codec/PayRequest.h"

#include "common/Error.h"
#include "common/ExtArea.h"
#include "common/Value.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

class RelayOfferMarks;

/**
 * Paying a relay (pp-specs contracts/relay/PAYMENT.md), the app's side: the relay's offers, the owner's `offer-set`,
 * and the account's quote (`pay-quote`), checked against the offer before a payment request
 * (core/payment/codec/PayRequest.h) is made from it.
 */

/** The quote answer's version. */
inline constexpr int64_t kRelayPayQuoteSchemaVersion = 1;
/** The `offers` answer's version. */
inline constexpr int64_t kRelayOffersSchemaVersion = 1;

/** The refusal codes of these calls (PAYMENT.md § Refusals). */
// kInviteRequiredCode: RelayAudience.h (registration reads it too).
inline constexpr char kPaymentRequiredCode[] = "payment_required";
inline constexpr char kPaymentUnavailableCode[] = "payment_unavailable";
inline constexpr char kBusyCode[] = "busy";
inline constexpr char kInvalidRequestCode[] = "invalid_request";

/**
 * A relay's `402 payment_required` to this account's own call (register/start, register/finish, a provider receipt's
 * renewal): the account has no paid time at that priced relay. AppError Network::PaymentRequired, final until paid;
 * RelayRegistrationFailureCode reads it as `payment`, so a page can say "pay" and not "unreachable". Not
 * NoteRelayRefusal's: a send's 402 is the recipient's initiation floor, which the send's caller reads.
 */
std::optional<Error> RelayAccountPaymentRefusal(long status, const std::string& body);

enum class RelayPayState : uint8_t {
  /** The relay is free, or the account is its provider's own: nothing to pay. */
  kFree,
  /** The status of an account with no kept quote. */
  kNone,
  /** A quote not yet paid in full. */
  kPending,
  /** Paid in full: the account's paid time moved forward. */
  kCredited,
  /** Ended unpaid. */
  kExpired,
};

/** "free", "none", "pending", "credited", "expired". */
std::string_view RelayPayStateName(RelayPayState state);

/**
 * A relay's answer to `pay-quote` (PAYMENT.md § The quote call). `free` and `none` carry `paid_until` alone; the other
 * states carry the quote.
 */
struct RelayPayQuote {
  RelayPayState state = RelayPayState::kNone;
  /** Unix ms: the account's paid time today, or 0. */
  int64_t paid_until = 0;
  /** The quote (pending, credited, expired). */
  std::string network;
  uint64_t pay_to = 0;
  /** `periods` × the offer's price, as the relay quoted it. */
  uint64_t amount = 0;
  /** The counted transfers so far. */
  uint64_t received = 0;
  /**
   * The transfers in a block that is not final yet (PAYMENT.md § Admitted before it is final); 0 when the answer has
   * none (none seen, or a relay that does not read ahead of finality). Read on a pending or expired quote only.
   */
  uint64_t seen = 0;
  /** Unix ms: the end of the account's admission on what is seen, or 0 when it is not admitted so. */
  int64_t admitted_until = 0;
  uint64_t periods = 0;
  std::string reference;
  /** Unix ms. */
  int64_t expires_at = 0;

  bool HasQuote() const { return state != RelayPayState::kFree && state != RelayPayState::kNone; }
  bool operator==(const RelayPayQuote&) const = default;
};

/**
 * Reads the answer: `schema_version` 1 (above: AppError::NewerFormat), a known `state`, `paid_until`, and for a quote
 * its fields (decimal strings as PayRequest's, `periods` 1 to 12, a reference as a relay writes it). A pending or
 * expired quote may carry `seen` (a decimal string) and `admitted_until` (Unix ms above 0): absent, 0 and none; either
 * malformed, the quote is. A credited quote's are not read. Unknown keys are ignored.
 */
Roe<RelayPayQuote> RelayPayQuoteFromJson(const Object& json);
/** The answer's JSON, as a relay writes it (tests, a serving node). */
Object RelayPayQuoteToJson(const RelayPayQuote& quote);

/**
 * The app's check before it shows a quote (PAYMENT.md § The quote call): the offer is payable (RelayOfferPayment), and
 * the quote's `network` and `pay_to` are the offer's and its `amount` is `periods` × the offer's price.
 */
bool RelayPayQuoteMatchesOffer(const RelayPayQuote& quote, const RelayOffer& offer);

/**
 * The payment request for a quote (PAYMENT.md § The payment request): a pending quote that matches `offer`, for what
 * is left of it (`amount` − `received` − `seen`). An error when the quote is not pending, does not match, or nothing is
 * left (no request once `received` and `seen` together reach `amount`: a person who paid is not asked again while the
 * payment settles).
 */
Roe<PayRequest> PayRequestForQuote(const RelayPayQuote& quote, const RelayOffer& offer);

/**
 * `offers`' answer read (NODE_RELAY_RECORDS.md § Offer): `{schema_version: 1, offers: [...]}` (above version 1:
 * AppError::NewerFormat). The first entry for each known `who` is checked (ReadSignedRelayOffer under the owner's key,
 * the relay's id, the owner as provider), and one that fails is left out: a bad entry reads as no offer. An entry whose
 * `who` is not a known name, and every later entry for a `who` already seen (the contract allows one per `who`), are
 * dropped unchecked, so no answer costs more than one signature check per known `who` (§ Giving a relay its offer, the
 * answers).
 */
Roe<std::vector<RelayOffer>> ReadRelayOffers(const Object& json, const RelayId& relay_id, const std::string& owner,
                                             const std::string& owner_key_b64);
/** `offers`' answer for `offers` (tests, a serving node). */
Object RelayOffersToJson(const std::vector<RelayOffer>& offers);

/**
 * `offers`' whole answer (NODE_RELAY_RECORDS.md § What the relay says of itself): the offers, and the relay's own word
 * beside them, unsigned. A reader from before those keys ignores them.
 */
struct RelayOffersAnswer {
  std::vector<RelayOffer> offers;
  /**
   * Read with RelayOfferMarks: each `who` whose offer here is older than one this app saw before. That offer is not in
   * `offers` and is not the owner's present terms: neither free nor priced, so no quote is checked against it.
   */
  std::vector<RelayOfferWho> older_than_seen;
  /** The `networkId` of each ledger network the relay can read (where a priced offer's `pay_to` may be). */
  std::vector<std::string> payment_networks;
  /** What the relay enforces now; none from a relay that does not say. */
  std::optional<RelayLimits> limits;
  /** The provider's end notice, when it gave one that checks (the owner's, for this relay); none otherwise. */
  std::optional<RelayEndNotice> end;

  bool operator==(const RelayOffersAnswer&) const = default;
};
/**
 * ReadRelayOffers' offers, and the relay's own keys: a network id that is not well-formed is left out, and `limits`
 * that do not read are none, as is an `end` notice that does not check as an offer does (the offers still stand).
 */
Roe<RelayOffersAnswer> ReadRelayOffersAnswer(const Object& json, const RelayId& relay_id, const std::string& owner,
                                             const std::string& owner_key_b64);
/**
 * As above, against `marks`: an offer older than the newest seen for its `who` is not taken (it goes to
 * `older_than_seen`), and the offers taken move the marks.
 */
Roe<RelayOffersAnswer> ReadRelayOffersAnswer(const Object& json, const RelayId& relay_id, const std::string& owner,
                                             const std::string& owner_key_b64, RelayOfferMarks& marks);
/** `offers`' whole answer (a serving node, tests). */
Object RelayOffersAnswerToJson(const RelayOffersAnswer& answer);

enum class RelayOfferSetOutcome : uint8_t {
  /** Taken, or already held (`{}`). */
  kTaken,
  /** `invalid_request`: not the owner's offer for this relay, not valid now, not newer, or priced and not payable. */
  kRefused,
  /**
   * `payment_unavailable`: priced on a ledger network the relay cannot read, or a `pay_to` account the ledger did not
   * confirm (RelayOfferSetResult::payment_reason).
   */
  kPaymentUnavailable,
};

enum class RelayEndSetOutcome : uint8_t {
  /** Taken, or already held (`{}`). */
  kTaken,
  /** `invalid_request`: not the owner's for this relay, not valid now, not newer, or ending inside a grace period. */
  kRefused,
};

enum class RelayPayQuoteOutcome : uint8_t {
  /** RelayPayQuoteResult::quote is the answer (any state). */
  kAnswered,
  /** `invite_required`: not registered there and no usable invite. */
  kInviteRequired,
  /** `payment_unavailable`: the relay has a price but cannot take payment now. Try later. */
  kPaymentUnavailable,
  /** `busy`: too many references kept. */
  kBusy,
};

struct RelayPayQuoteResult {
  RelayPayQuoteOutcome outcome = RelayPayQuoteOutcome::kAnswered;
  RelayPayQuote quote;
  /** kPaymentUnavailable: why, when the relay said (`body.reason`). */
  RelayPaymentUnavailableReason payment_reason = RelayPaymentUnavailableReason::kNone;
  /**
   * kRevoked: the relay's owner revoked this account (`"membership": "revoked"` on the answer, any outcome). The app
   * stops using the relay at once, as for `receipt_revoked`.
   */
  RelayMembership membership = RelayMembership::kUnstated;
};

/** `offer-set`'s outcome with what its refusal's body says. */
struct RelayOfferSetResult {
  RelayOfferSetOutcome outcome = RelayOfferSetOutcome::kTaken;
  /** kPaymentUnavailable: why (`no_network`, `no_account`, `ledger_unreachable`, …), when the relay said. */
  RelayPaymentUnavailableReason payment_reason = RelayPaymentUnavailableReason::kNone;
  /** kRefused for an offer that promises more than the relay enforces: the relay's limits, to build the offer again. */
  std::optional<RelayLimits> limits;
};

/**
 * A node relay's payment calls, over a transport to it (Amp's `/pp/rpc/relay/1.0.0`; `offers` also over HTTPS). The
 * audience is what `pay-quote` is signed for (RelayPins::AudienceFor, or a contact's relay's). Blocking: a worker
 * thread.
 */
class RelayPaymentClient {
public:
  RelayPaymentClient(std::shared_ptr<IRelayTransport> transport, std::shared_ptr<IRelayAudience> audience);

  /** `offers`, read by ReadRelayOffers for the relay `relay_id` its owner `owner` (key `owner_key_b64`) offers. */
  Roe<std::vector<RelayOffer>> Offers(const RelayId& relay_id, const std::string& owner,
                                      const std::string& owner_key_b64);
  /** `offers`' whole answer, read by ReadRelayOffersAnswer. */
  Roe<RelayOffersAnswer> OffersAnswer(const RelayId& relay_id, const std::string& owner,
                                      const std::string& owner_key_b64);
  /** `offers`' whole answer, read by ReadRelayOffersAnswer against `marks`. */
  Roe<RelayOffersAnswer> OffersAnswer(const RelayId& relay_id, const std::string& owner,
                                      const std::string& owner_key_b64, RelayOfferMarks& marks);

  /**
   * The owner's `offer-set`: `offer`, signed (SignRelayOffer), as the body; the outcome with what the refusal's body
   * says. An error for no answer or another refusal.
   */
  Roe<RelayOfferSetResult> OfferSet(const RelayOffer& offer);
  /** OfferSet's outcome alone. */
  Roe<RelayOfferSetOutcome> SetOffer(const RelayOffer& offer);
  /**
   * The owner's `end-set`: the provider's end notice, signed (SignRelayEndNotice), as the body. An error for no answer
   * or another refusal (`relay_upgrade_required` typed, NoteRelayRefusal).
   */
  Roe<RelayEndSetOutcome> SetEnd(const RelayEndNotice& notice);

  /**
   * `pay-quote`, signed by `sign` (the account key, typed `public_key_b64`) at `timestamp`: `periods` 1 to 12 asks for
   * a quote, 0 for the status (QuoteStatus). `invite` (the account's invite there, when it has one) goes beside the
   * signed fields. The outcome of each refusal PAYMENT.md names; an error for no answer, any other refusal
   * (NoteRelayRefusal's typed ones first), an answer that does not read, or `periods` above 12.
   */
  Roe<RelayPayQuoteResult> Quote(const std::string& public_key_b64, uint64_t periods,
                                 const std::optional<Object>& invite, const RelayAuthSigner& sign, int64_t timestamp,
                                 const pp::ExtArea& ext = {});
  Roe<RelayPayQuoteResult> QuoteStatus(const std::string& public_key_b64, const std::optional<Object>& invite,
                                       const RelayAuthSigner& sign, int64_t timestamp);

private:
  std::shared_ptr<IRelayTransport> transport_;
  std::shared_ptr<IRelayAudience> audience_;
};

} // namespace pp::core
