#pragma once

#include "core/net/certificate/RelayLimits.h"
#include "core/net/certificate/RelayOwnership.h"

#include "core/crypto/CryptoTypes.h"
#include "core/crypto/RelayId.h"
#include "core/crypto/SignedReceive.h"

#include "common/Error.h"
#include "common/ExtArea.h"
#include "common/Value.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The node relay's records (pp-specs contracts/relay/NODE_RELAY_RECORDS.md): the invite that admits an account to a
 * node relay, and the offer its owner makes there. Each names its provider and is signed with the provider's authority:
 * today the provider's account key, whose hash is the provider id. The owner's revoke of an invite is a signed call
 * (core/net/RegistrationSignPayload.h `BuildRelayInviteRevokeSignBytes`); ownership is RelayOwnership.h. Every record
 * keeps its extension area for a later chain of authority (`authority`, 0x0005).
 *
 *   invite = "pp-browser:relay-invite" 00 ‖ u8 1 ‖ 32 bytes relay id ‖ LenUtf8 provider ‖ LenUtf8 invitee_account_id
 *            ‖ i64 issued_at ‖ i64 expires_at ‖ ext area
 *   offer  = "pp-browser:relay-offer" 00 ‖ u8 1 ‖ LenUtf8 provider ‖ 32 bytes relay id ‖ u8 who (1 friends, 2 anyone)
 *            ‖ u32 retention_days ‖ u64 max_records ‖ u64 max_bytes ‖ u64 price_minor ‖ LenUtf8 currency
 *            ‖ u8 period (0 none, 1 month) ‖ i64 issued_at ‖ ext area
 *
 * A priced offer names where it is paid in its non-critical `pay_to` entry (0x0006; pp-specs PAYMENT.md):
 *
 *   pay_to = LenUtf8 networkId ‖ u64 account number
 */

// Frozen wire values: released peers verify these exact bytes, so they keep their historical text (an app's former
// name); never change them.
inline constexpr uint8_t kRelayInviteVersion = 1;
inline constexpr char kRelayInviteDomain[] = "pp-browser:relay-invite";
inline constexpr char kRelayInviteVersionKey[] = "invite_version";
/**
 * What a node relay says of this account's membership beside its own fields (`"membership"` on the answers to the
 * account's `poll_inbox` and `pay-quote`; NODE_RELAY_RECORDS.md § Membership). Not the store's `standing`.
 */
inline constexpr char kRelayMembershipKey[] = "membership";
enum class RelayMembership : uint8_t {
  /** The answer says nothing (a member, or a relay from before the key), or a value this app does not know. */
  kUnstated,
  /** `"revoked"`: the owner revoked the account, or a new owner took the relay. Stop using it at once. */
  kRevoked,
};
/** The membership `answer` (an answer's JSON body) states. */
RelayMembership RelayMembershipOf(const Object& answer);
/** `answer` with the membership set (kUnstated: the key removed). The relay's side and tests. */
void SetRelayMembership(Object& answer, RelayMembership membership);

/** An invite lasts at most 90 days; the owner's app renews it with 30 days left (the relay-grant sweep). */
inline constexpr int64_t kMaxRelayInviteLifetimeMs = 90LL * 24 * 60 * 60 * 1000;
inline constexpr int64_t kRelayInviteRenewBeforeMs = 30LL * 24 * 60 * 60 * 1000;
/** How far ahead of the relay's clock an invite's `issued_at` may be. */
inline constexpr int64_t kRelayInviteClockSkewMs = 5LL * 60 * 1000;

/** An invite (§ Invite): the provider admits `invitee_account_id` to its relay `relay_id` until `expires_at`. */
struct RelayInvite {
  RelayId relay_id;
  std::string provider;
  std::string invitee_account_id;
  /** Unix ms. */
  int64_t issued_at = 0;
  int64_t expires_at = 0;
  pp::ExtArea ext;
  /** Typed, standard base64. */
  std::string signature;

  bool operator==(const RelayInvite&) const = default;
};

/** `{invite_version: 1, relay_id, provider, invitee_account_id, issued_at, expires_at, ext_b64 (when not empty), signature}`. */
Object RelayInviteToJson(const RelayInvite& invite);
/**
 * Steps 1–3 of the receiver's order: `invite_version` (missing or below 1: refused; above: AppError::NewerFormat), the
 * fields (ids of 1 to 256 bytes, a relay id), the signature's algorithm id (unknown: NewerFormat). Nothing verified.
 */
Roe<RelayInvite> RelayInviteFromJson(const Object& json);
ByteVector RelayInviteSignedBytes(const RelayInvite& invite);
/** `invite` signed as its fields are. */
Roe<RelayInvite> SignRelayInvite(RelayInvite invite, const ProviderBytesSigner& sign);
/**
 * Steps 1–5 for an invite's JSON under the provider's key (`provider_key_b64`, typed; it must hash to the invite's
 * provider): the verdict, and `received` when accepted.
 */
SignedReceipt ReadSignedRelayInvite(const Object& json, const std::string& provider_key_b64, RelayInvite* received);
/**
 * The relay's whole check: ReadSignedRelayInvite, then its relay id is `relay_id`, its provider the relay's `owner`, it
 * names `invitee`, it lasts more than 0 and at most 90 days, `now_ms` is within it (issued no more than 5 minutes
 * ahead), and it was issued after the owner last revoked the invitee (`revoked_at`, 0 when never). "Update needed" is
 * AppError::NewerFormat (`relay_upgrade_required`); every other refusal is `invite_required`.
 */
Roe<RelayInvite> ReceiveRelayInvite(const Object& json, const RelayId& relay_id, const std::string& owner,
                                    const std::string& invitee, const std::string& owner_key_b64, int64_t revoked_at,
                                    int64_t now_ms);
/** The owner's app renews an invite once less than kRelayInviteRenewBeforeMs is left of it. */
bool RelayInviteDueForRenewal(const RelayInvite& invite, int64_t now_ms);

inline constexpr uint8_t kRelayOfferVersion = 1;
inline constexpr char kRelayOfferDomain[] = "pp-browser:relay-offer";
inline constexpr char kRelayOfferVersionKey[] = "offer_version";
/** The offer's price unit for now. */
inline constexpr char kRelayOfferCurrency[] = "pp_credit";

/** Who the owner offers the relay to: friends for now; anyone is defined, not offered until designed. */
enum class RelayOfferWho : uint8_t { Friends = 1, Anyone = 2 };
/** How often the price is paid: none, or each month. */
enum class RelayOfferPeriod : uint8_t { None = 0, Month = 1 };

/** An offer (§ Offer): what the owner offers on its relay, served unsigned by the relay and signed by the owner. */
struct RelayOffer {
  std::string provider;
  RelayId relay_id;
  RelayOfferWho who = RelayOfferWho::Friends;
  /** The relay's limits. */
  uint32_t retention_days = 0;
  uint64_t max_records = 0;
  uint64_t max_bytes = 0;
  /** The price per period in minor units of `currency`; 0 is free. How a priced offer is paid is the contract's. */
  uint64_t price_minor = 0;
  std::string currency = kRelayOfferCurrency;
  RelayOfferPeriod period = RelayOfferPeriod::Month;
  /** Unix ms. */
  int64_t issued_at = 0;
  pp::ExtArea ext;
  /** Typed, standard base64. */
  std::string signature;

  bool operator==(const RelayOffer&) const = default;
};

/**
 * `{offer_version: 1, provider, relay_id, who ("friends" | "anyone"), limits: {retention_days, max_records, max_bytes},
 * price: {amount_minor, currency, period ("none" | "month")}, issued_at, ext_b64 (when not empty), signature}`.
 */
Object RelayOfferToJson(const RelayOffer& offer);
/**
 * Steps 1–3, as RelayInviteFromJson: the version, the fields (an unknown `who` or `period` is refused; the limits and
 * the price plain JSON integers, 0 to 2^63 − 1, never strings), the algorithm.
 */
Roe<RelayOffer> RelayOfferFromJson(const Object& json);
ByteVector RelayOfferSignedBytes(const RelayOffer& offer);
/**
 * Refused: `max_records`, `max_bytes` or `price_minor` above 2^63 − 1, which the JSON form cannot carry, and a priced
 * offer that is not payable (RelayOfferPayment), which no relay takes.
 */
Roe<RelayOffer> SignRelayOffer(RelayOffer offer, const ProviderBytesSigner& sign);
/**
 * Steps 1–5 for an offer's JSON under the provider's key (typed, base64; it must hash to the offer's provider). Whether
 * the provider owns the relay is OwnsRelayBothWays (its certificate and card).
 */
SignedReceipt ReadSignedRelayOffer(const Object& json, const std::string& provider_key_b64, RelayOffer* received);
/** What a payment promise's `service_ref` names: `offer:<relay id>:<issued_at>`. */
std::string RelayOfferServiceRef(const RelayOffer& offer);

/** The offer's `pay_to` entry (0x0006, not critical): the ledger network and the provider's account a price is paid to. */
inline constexpr uint16_t kRelayPayToEntryType = 0x0006;
/** A quote buys 1 to this many periods (PAYMENT.md § The quote call). */
inline constexpr uint64_t kMaxRelayPayPeriods = 12;
/** A priced offer's `price_minor` is at most ⌊(2^64 − 1) / 12⌋, so the price of any quote fits a ledger amount (u64). */
inline constexpr uint64_t kMaxRelayOfferPriceMinor = UINT64_MAX / kMaxRelayPayPeriods;

/** Where a priced offer is paid: a ledger's `networkId` (1 to 256 bytes, no control character) and an account on it. */
struct RelayPayTo {
  std::string network_id;
  uint64_t account = 0;

  bool operator==(const RelayPayTo&) const = default;
};

/** The offer's `pay_to` entry; none when it has none or the entry is malformed (a reader still takes the offer). */
std::optional<RelayPayTo> RelayOfferPayTo(const RelayOffer& offer);
/** `ext` with its `pay_to` entry set to `pay_to` (its other entries kept). Refused: a malformed network id, a full area. */
Roe<pp::ExtArea> WithRelayPayTo(const pp::ExtArea& ext, const RelayPayTo& pay_to);

/** A price above 0: the relay is not free (PAYMENT.md § The price). */
inline bool RelayOfferIsPriced(const RelayOffer& offer) {
  return offer.price_minor > 0;
}
/**
 * Where a priced offer is paid, when an app may pay it and a relay takes it as its own: currency `pp_credit`, period
 * `month`, `price_minor` at most kMaxRelayOfferPriceMinor and a well-formed `pay_to`. An error for a free offer or one
 * that is not payable (readers still take any currency within the bounds on the record).
 */
Roe<RelayPayTo> RelayOfferPayment(const RelayOffer& offer);

/** `offer` promises no more than `enforced`: its retention, records and bytes each at most the relay's. */
bool RelayOfferWithin(const RelayOffer& offer, const RelayMailboxLimits& enforced);

/**
 * Why a relay cannot take payment (`payment_unavailable`'s `body.reason`, pp-specs PAYMENT.md § Refusals), on
 * `pay-quote` and `offer-set` alike.
 */
enum class RelayPaymentUnavailableReason : uint8_t {
  /** None given (a relay from before the reasons). */
  kNone,
  /** The relay has no network card and no setting for the network. */
  kNoNetwork,
  /** No ledger node answered. */
  kLedgerUnreachable,
  kWrongNetwork,
  kHistoryInDoubt,
  /** The ledger does not confirm the `pay_to` account. */
  kNoAccount,
  /** A reason this code does not know. */
  kOther,
};
/** "no_network", …; "" for kNone and kOther. */
std::string_view RelayPaymentUnavailableReasonName(RelayPaymentUnavailableReason reason);
/** kNone for "", kOther for a name this code does not know. */
RelayPaymentUnavailableReason RelayPaymentUnavailableReasonOf(std::string_view name);

enum class RelayOfferSetVerdict : uint8_t {
  /** A newer offer for its `who`: the relay serves it in place of the one it held. */
  kTaken,
  /** The offer the relay holds, sent again: answered as taken. */
  kAlreadyHeld,
  /**
   * `invalid_request`: not the owner's offer for this relay, not to friends, not valid now, not newer, or priced and
   * not payable.
   */
  kRefused,
  /** `relay_upgrade_required`: a newer offer version, an unknown signature algorithm or an unknown critical entry. */
  kUpgradeRequired,
  /** `payment_unavailable`: priced on a ledger network the relay has no network card or setting for. */
  kPaymentUnavailable,
};

struct RelayOfferSet {
  RelayOfferSetVerdict verdict = RelayOfferSetVerdict::kRefused;
  /** kTaken, kAlreadyHeld: the offer. */
  RelayOffer offer;
  /** kRefused because the offer promises more than the relay enforces: the refusal's `body` holds the relay's limits. */
  bool above_limits = false;
  /**
   * kRefused because the relay names no owner or the offer's `provider` is not its owner: answered `owner_only` (403,
   * pp-specs OWNER_STATUS.md § Refusals), not `invalid_request`.
   */
  bool owner_only = false;
  /** kPaymentUnavailable: why (`body.reason`). */
  RelayPaymentUnavailableReason payment_reason = RelayPaymentUnavailableReason::kNone;
  /** Why it was refused, for a log line. */
  std::string reason;
};

/**
 * The relay's `offer-set` (NODE_RELAY_RECORDS.md § Giving a relay its offer). First, a relay that names no owner
 * (`owner` empty), or an offer whose `provider` is not `owner` (read before the signature, when the relay holds its
 * owner's key), is refused with `owner_only`. Then ReadSignedRelayOffer under the owner's
 * key (update needed: kUpgradeRequired; the receiver's order finds an unknown critical entry after the signature), then
 * its relay id is `relay_id`, its provider `owner`, its `who` friends, its `issued_at` at most 5 minutes ahead of
 * `now_ms`, a priced one is payable (RelayOfferPayment). Then against `held` (the offers the relay serves, one per `who`): the same
 * offer is kAlreadyHeld, one issued no later than the held one for its `who` is refused. Then an offer that promises
 * more than `enforced` (the relay's mailbox limits, when given) is refused with `above_limits`. Last, a priced offer's
 * network must be one of `known_networks` (the networkIds of the relay's ledger network cards or settings; a ledger
 * node that is down for now does not matter here), else kPaymentUnavailable (`no_network`). What follows kTaken is the
 * relay's: it reads the `pay_to` account on the ledger, and refuses `payment_unavailable` with `no_account` or
 * `ledger_unreachable`.
 */
RelayOfferSet ReceiveRelayOfferSet(const Object& json, const RelayId& relay_id, const std::string& owner,
                                   const std::string& owner_key_b64, const std::vector<RelayOffer>& held,
                                   const std::vector<std::string>& known_networks, int64_t now_ms,
                                   const std::optional<RelayMailboxLimits>& enforced = std::nullopt);

/**
 * The end notice (NODE_RELAY_RECORDS.md § The end notice): a provider says when its relay stops, at least a grace
 * period ahead, so the people on it can move what it keeps for them. It covers the whole relay. `ends_at` 0 withdraws
 * an earlier notice. Given to the relay by `end-set` (unsigned: the record signs itself), served as `end` in `offers`'
 * answer and as `usage.ends_at`.
 *
 *   end = "pp-browser:relay-end" 00 ‖ u8 1 ‖ LenUtf8 provider ‖ 32 bytes relay id ‖ i64 issued_at ‖ i64 ends_at
 *         ‖ ext area
 */
inline constexpr uint8_t kRelayEndVersion = 1;
inline constexpr char kRelayEndDomain[] = "pp-browser:relay-end";
inline constexpr char kRelayEndVersionKey[] = "end_version";

struct RelayEndNotice {
  std::string provider;
  RelayId relay_id;
  /** Unix ms. */
  int64_t issued_at = 0;
  /** When the relay stops, Unix ms; 0 withdraws a notice. */
  int64_t ends_at = 0;
  pp::ExtArea ext;
  /** Typed, standard base64. */
  std::string signature;

  bool operator==(const RelayEndNotice&) const = default;
};

/** `{end_version: 1, provider, relay_id, issued_at, ends_at, ext_b64 (when not empty), signature}`. */
Object RelayEndNoticeToJson(const RelayEndNotice& notice);
/** Steps 1–3, as RelayOfferFromJson. */
Roe<RelayEndNotice> RelayEndNoticeFromJson(const Object& json);
ByteVector RelayEndNoticeSignedBytes(const RelayEndNotice& notice);
/** Refused: a negative `ends_at`. */
Roe<RelayEndNotice> SignRelayEndNotice(RelayEndNotice notice, const ProviderBytesSigner& sign);
/** Steps 1–5 for a notice's JSON under the provider's key (typed, base64; it must hash to the notice's provider). */
SignedReceipt ReadSignedRelayEndNotice(const Object& json, const std::string& provider_key_b64,
                                       RelayEndNotice* received);

enum class RelayEndSetVerdict : uint8_t {
  /** A newer notice: the relay serves it in place of the one it held. */
  kTaken,
  /** The notice the relay holds, sent again: answered as taken. */
  kAlreadyHeld,
  /** `invalid_request`: not the owner's for this relay, issued ahead, not newer, or ending inside a grace period. */
  kRefused,
  /** `relay_upgrade_required`: a newer version, an unknown signature algorithm or an unknown critical entry. */
  kUpgradeRequired,
};

struct RelayEndSet {
  RelayEndSetVerdict verdict = RelayEndSetVerdict::kRefused;
  /** kTaken, kAlreadyHeld: the notice. */
  RelayEndNotice notice;
  /**
   * kRefused because the relay names no owner or the notice's `provider` is not its owner: answered `owner_only` (403,
   * pp-specs OWNER_STATUS.md § Refusals), not `invalid_request`.
   */
  bool owner_only = false;
  /** Why it was refused, for a log line. */
  std::string reason;
};

/**
 * The relay's `end-set`, under the checks of `offer-set` that apply (the caller holds `owner_key_b64`, its owner's):
 * `owner_only` first, as there; then ReadSignedRelayEndNotice, its relay id and owner as provider, `issued_at` at most 5 minutes ahead of `now_ms`; then
 * against `held`: the same notice is kAlreadyHeld, one issued no later is refused. Last, an `ends_at` that is not 0 and
 * earlier than `issued_at` plus `grace_s` is refused.
 */
RelayEndSet ReceiveRelayEndSet(const Object& json, const RelayId& relay_id, const std::string& owner,
                               const std::string& owner_key_b64, const std::optional<RelayEndNotice>& held,
                               uint64_t grace_s, int64_t now_ms);

/** "friends", "anyone"; "none", "month". */
std::string_view RelayOfferWhoName(RelayOfferWho who);
std::string_view RelayOfferPeriodName(RelayOfferPeriod period);

} // namespace pp::core
