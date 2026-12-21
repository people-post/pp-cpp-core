#pragma once

#include "core/net/certificate/RelayCertificate.h"
#include "core/net/certificate/RelayOwnership.h"
#include "core/people/AccountCard.h"

#include "core/crypto/CryptoTypes.h"
#include "core/crypto/RelayId.h"

#include "common/Error.h"
#include "common/ExtArea.h"
#include "common/Value.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The provider receipt (pp-specs contracts/relay/PROVIDER_RECEIPT.md; node-services NS016): an account registers once
 * per provider, and the registrar answers a short-lived record, signed with the provider's authority, that every
 * service of the provider checks in-process. Account-level and not a bearer credential: the request is the account's
 * (or a device on its card's) own signed call, and the receipt says the provider admits it. A signed revoke record ends
 * an account's receipts at every service at once.
 *
 *   signed = "pp-browser:provider-receipt" 00 ‖ u8 1 ‖ LenUtf8 provider ‖ u8 signer ‖ [signer 2: 32 bytes relay id]
 *            ‖ LenUtf8 account_id ‖ u8 n ‖ n × LenUtf8 service ‖ 16 bytes receipt_id ‖ i64 issued_at
 *            ‖ i64 expires_at ‖ ext area
 *   signed = "pp-browser:provider-receipt-revoke" 00 ‖ u8 1 ‖ LenUtf8 provider ‖ u8 signer ‖ [signer 2: relay id]
 *            ‖ LenUtf8 account_id ‖ i64 revoked_at ‖ ext area
 *
 * `signer` 1 is the provider's own key (an account provider's account key, whose hash is its id); 2 a relay the
 * provider owns both ways (core/net/certificate/RelayOwnership.h), whose highest-sequence certificate (unexpired; never
 * a lower one) certifies the signing key that signed.
 * `n` 0 is every service; else 1 to 16 names of 1 to 32 bytes of `[a-z0-9-]`, strictly ascending. Integers big endian,
 * lengths u64 (the pp binary wire profile). Pure: no I/O, the clock is the caller's `now_ms`.
 */

/**
 * The outside version (`receipt_version`, `revoke_version`) and the byte after the domain. The domains are frozen wire
 * values released peers verify: they keep their historical text (an app's former name); never change them.
 */
inline constexpr uint8_t kProviderReceiptVersion = 1;
inline constexpr char kProviderReceiptDomain[] = "pp-browser:provider-receipt";
inline constexpr char kProviderReceiptRevokeDomain[] = "pp-browser:provider-receipt-revoke";
inline constexpr char kProviderReceiptVersionKey[] = "receipt_version";
inline constexpr char kProviderReceiptRevokeVersionKey[] = "revoke_version";

/** A registrar issues receipts for this long by default (NS016); the app renews one with kProviderReceiptRenewBeforeMs left. */
inline constexpr int64_t kProviderReceiptLifetimeMs = 7LL * 24 * 60 * 60 * 1000;
inline constexpr int64_t kProviderReceiptRenewBeforeMs = 2LL * 24 * 60 * 60 * 1000;
/**
 * A registration or receipt renewed with its end unmoved (the paid time caps it) is asked again no sooner than this,
 * not at once (pp-specs NODE_RELAY_RECORDS.md § Membership): one cadence with the receipt sweep. A payment, or a change
 * of the account's providers, asks at once.
 */
inline constexpr int64_t kUnmovedEndRetryMs = 6LL * 60 * 60 * 1000;
/** A verifier refuses a longer receipt; a service keeps a revoke this long after its `revoked_at`. */
inline constexpr int64_t kProviderReceiptMaxLifetimeMs = 30LL * 24 * 60 * 60 * 1000;
/** How far ahead of the service's clock `issued_at` (and a revoke's `revoked_at`) may be. */
inline constexpr int64_t kProviderReceiptClockSkewMs = 5LL * 60 * 1000;

inline constexpr size_t kProviderReceiptIdBytes = 16;
inline constexpr size_t kMaxReceiptServices = 16;
inline constexpr size_t kMaxReceiptServiceNameBytes = 32;

/** `services` for every service of the provider (`n = 0`). */
inline constexpr char kReceiptAllServices[] = "all";
/** The service names of the contract's table: the relay protocol, the LLM gateway, a serving node's egress. */
inline constexpr char kReceiptServiceRelay[] = "relay";
inline constexpr char kReceiptServiceLlm[] = "llm";
inline constexpr char kReceiptServiceEgress[] = "egress";
/** `signer` for the provider's own key. */
inline constexpr char kReceiptProviderSigner[] = "provider";

/** A service name: 1 to 32 bytes of `[a-z0-9-]`. */
bool IsReceiptServiceName(std::string_view name);

/** Which of the provider's keys signed a receipt or a revoke. */
struct ProviderReceiptSigner {
  /** None: the provider's own key (`"provider"`). Else the relay whose certified signing key signed (`relay:…`). */
  RelayId relay;

  bool IsProvider() const { return relay.empty(); }
  /** `"provider"` or the relay id's text. */
  std::string ToString() const;
  /** From its JSON text; none when it is neither `"provider"` nor a relay id. */
  static std::optional<ProviderReceiptSigner> Parse(std::string_view text);

  bool operator==(const ProviderReceiptSigner&) const = default;
};

using ProviderReceiptId = std::array<uint8_t, kProviderReceiptIdBytes>;

/** A receipt (its JSON: ProviderReceiptToJson). */
struct ProviderReceipt {
  /** The provider's id: an Account ID (`account:…`) now; an organisation's later. At most 256 bytes. */
  std::string provider;
  ProviderReceiptSigner signer;
  /** The admitted account. At most 256 bytes; the provider's own account too. */
  std::string account_id;
  /** Empty: `"all"`. Else the services that accept it, strictly ascending. */
  std::vector<std::string> services;
  /** 16 random bytes (lowercase hex in the JSON): names the receipt in logs and metering. */
  ProviderReceiptId receipt_id{};
  /** Unix ms. */
  int64_t issued_at = 0;
  /** Unix ms; `0 < expires_at − issued_at ≤ 30 days`. */
  int64_t expires_at = 0;
  /** The signed extension area (`ext_b64`): kept as received, unknown non-critical entries included. */
  pp::ExtArea ext;
  /** Typed (algorithm id, then the signature), standard base64. */
  std::string signature;

  /** `services` is `"all"` or lists `service`. */
  bool Covers(std::string_view service) const;
  /** `receipt_id` as the JSON carries it: 32 lowercase hex digits. */
  std::string ReceiptIdHex() const;

  bool operator==(const ProviderReceipt&) const = default;
};

/** A revoke: every receipt of `account_id` from `provider` issued at or before `revoked_at` is refused. */
struct ProviderReceiptRevoke {
  std::string provider;
  ProviderReceiptSigner signer;
  std::string account_id;
  /** Unix ms. */
  int64_t revoked_at = 0;
  pp::ExtArea ext;
  /** Typed, standard base64. */
  std::string signature;

  bool operator==(const ProviderReceiptRevoke&) const = default;
};

/** What a service answers (PROVIDER_RECEIPT.md § Refusals, PROTOCOL.md § Refusals): accepted, or a refusal code. */
enum class ProviderReceiptVerdict : uint8_t {
  Accepted = 0,
  /** `receipt_version` (`revoke_version`) missing or below 1: made by an older app. */
  ClientUpgradeRequired = 1,
  /** A newer version, an unknown signature algorithm or an unknown critical entry. */
  RelayUpgradeRequired = 2,
  /** Fields or bounds, another provider's, an unknown signer, a bad signature, another account's. */
  InvalidReceipt = 3,
  /** `now ≥ expires_at`. */
  ReceiptExpired = 4,
  /** Not for this service (or no receipt). */
  ReceiptRequired = 5,
  /** The provider revoked the account at or after `issued_at`. */
  ReceiptRevoked = 6,
  /** A device signed and the account's card does not verify. */
  InvalidAccountCard = 7,
  /** A device signed that is not on the account's newest card (or not over its own PeerId), or the card is another's. */
  AccountCardMismatch = 8,
  /** A revoke that does not verify (or revokes the provider's own account). */
  InvalidRevoke = 9,
};

/** The refusal code (`"receipt_expired"`, …; `"accepted"`), as the answers and the vector file carry it. */
std::string_view ProviderReceiptVerdictName(ProviderReceiptVerdict verdict);
/** The answer's status: 200, 426, 400, 401, 401, 403, 403, 400, 400, 400. */
int ProviderReceiptVerdictStatus(ProviderReceiptVerdict verdict);

/** A verdict and, when refused, why (for the log). */
struct ProviderReceiptCheck {
  ProviderReceiptVerdict verdict = ProviderReceiptVerdict::InvalidReceipt;
  std::string detail;

  bool accepted() const { return verdict == ProviderReceiptVerdict::Accepted; }
};

/** The provider's authority as a service holds it (§ Who signs): what resolves a receipt's or a revoke's signer. */
struct ProviderAuthority {
  /** This service's provider: a receipt naming another is refused (a serving node: its certificate's `owner`). */
  std::string provider;
  /** The provider's own signing key, typed, standard base64 (its card's or its configuration's). Empty: not held. */
  std::string signing_key_b64;
  /** The provider's half of ownership: its card's `owned_relays`. */
  std::vector<RelayId> owned_relays;
  /**
   * Relay certificates held, each accepted by ReceiveRelayCertificate (versions 1 and 2). Only the highest `sequence`
   * per relay id signs, and only until it expires: never a lower one.
   */
  std::vector<RelayCertificate> certificates;
};

/**
 * The authority of the provider whose card this is: the card verified at `now_ms` (VerifyAccountCard), its account the
 * provider, its signing key and its `owned_relays`.
 */
Roe<ProviderAuthority> ProviderAuthorityFromCard(const AccountCard& card, std::vector<RelayCertificate> certificates,
                                                 int64_t now_ms);

/**
 * Who sends the request a receipt rides (§ The account and its devices). The request is one of the service's own
 * signed calls (sign version 4): the service has verified its signature with `signing_key_b64` before.
 */
struct ReceiptRequester {
  /** The account the request is signed for (its `account_id`). */
  std::string account_id;
  /** The typed key that signed the request, standard base64: the account key, or a device key on the account's card. */
  std::string signing_key_b64;
  /** The account's newest card the service holds (from the request's `account_card`, or kept): a device needs it. */
  std::optional<AccountCard> account_card;
  /** Over Amp, the session's authenticated PeerId (a device's must be its card entry's); empty over HTTPS. */
  std::string amp_peer_id;
};

// The JSON and the signed bytes.

/**
 * `{receipt_version: 1, provider, signer, account_id, services ("all" or the names), receipt_id, issued_at, expires_at,
 * ext_b64 (when not empty), signature}`.
 */
Object ProviderReceiptToJson(const ProviderReceipt& receipt);
/** `{revoke_version: 1, provider, signer, account_id, revoked_at, ext_b64 (when not empty), signature}`. */
Object ProviderReceiptRevokeToJson(const ProviderReceiptRevoke& revoke);
/** The receipt's signed bytes, its fields as they are (a list is written in its order: the reader checks it). */
ByteVector ProviderReceiptSignedBytes(const ProviderReceipt& receipt);
ByteVector ProviderReceiptRevokeSignedBytes(const ProviderReceiptRevoke& revoke);

/**
 * Steps 1–3 for a receipt's JSON, with no key (the app reading back the receipt it keeps; the vectors' fields):
 * `receipt_version` (missing or below 1: refused as an older app's; above: AppError::NewerFormat), the fields within
 * their bounds, the signature's algorithm id (unknown: AppError::NewerFormat). Nothing is verified.
 */
Roe<ProviderReceipt> ProviderReceiptFromJson(const Object& json);
/** The same for a revoke's JSON (`revoke_version`). */
Roe<ProviderReceiptRevoke> ProviderReceiptRevokeFromJson(const Object& json);

// Verifying (§ How a service verifies a receipt): the first failure answers.

/**
 * Steps 1–8 for a receipt's JSON, which need no request: its version, its fields, the signature's algorithm, its
 * provider (`authority.provider`), its signer (the provider's key, or a relay's signing key when the relay is owned
 * both ways), the signature over the rebuilt bytes, an unknown critical entry, then its time (a lifetime of at most 30
 * days, issued no more than 5 minutes ahead of `now_ms`, not expired). `received` gets the receipt when accepted. A
 * service may keep it until `expires_at` and run only CheckReceiptForRequest on later requests.
 */
ProviderReceiptCheck ReceiveProviderReceipt(const Object& json, const ProviderAuthority& authority, int64_t now_ms,
                                            ProviderReceipt* received = nullptr);
/**
 * Steps 9–11 for a receipt received before (and its expiry again): it covers `service`; no revoke in `revokes` for its
 * provider and account has `revoked_at ≥ issued_at`; the request is signed for its account, by the account key (it
 * hashes to the Account ID) or by a device key on the account's newest card, which verifies at `now_ms` (over Amp,
 * from that device's PeerId). `revokes` are ones accepted by ReceiveProviderReceiptRevoke.
 */
ProviderReceiptCheck CheckReceiptForRequest(const ProviderReceipt& receipt, std::string_view service,
                                            const ReceiptRequester& requester,
                                            std::span<const ProviderReceiptRevoke> revokes, int64_t now_ms);
/** Every step: ReceiveProviderReceipt, then CheckReceiptForRequest. */
ProviderReceiptCheck VerifyProviderReceipt(const Object& json, std::string_view service,
                                           const ProviderAuthority& authority, const ReceiptRequester& requester,
                                           std::span<const ProviderReceiptRevoke> revokes, int64_t now_ms,
                                           ProviderReceipt* received = nullptr);
/**
 * A revoke's JSON (§ Revoke): steps 1–7 as a receipt's, with the same signers; `revoked_at` no more than 5 minutes
 * ahead of `now_ms`; not the provider's own account. The version, algorithm and critical-entry refusals are the
 * receipt's (`client_upgrade_required`, `relay_upgrade_required`); every other is `invalid_revoke`.
 */
ProviderReceiptCheck ReceiveProviderReceiptRevoke(const Object& json, const ProviderAuthority& authority,
                                                  int64_t now_ms, ProviderReceiptRevoke* received = nullptr);

/**
 * Keeps `revoke` (accepted) in `held`, the highest `revoked_at` per (provider, account), and drops every one past
 * `revoked_at` + 30 days at `now_ms`. True when `held` changed (applying one twice changes nothing).
 */
bool KeepProviderReceiptRevoke(std::vector<ProviderReceiptRevoke>& held, const ProviderReceiptRevoke& revoke,
                               int64_t now_ms);

// Issuing: the registrar (a serving node), the tests and the vectors.

/** What a registrar admits an account to. */
struct ProviderReceiptTerms {
  std::string provider;
  ProviderReceiptSigner signer;
  std::string account_id;
  /** Empty: every service. Else the names, in any order (written ascending). */
  std::vector<std::string> services;
  /** Unix ms: now. */
  int64_t issued_at = 0;
  /** At most kProviderReceiptMaxLifetimeMs. */
  int64_t lifetime_ms = kProviderReceiptLifetimeMs;
  /** None: 16 random bytes. */
  std::optional<ProviderReceiptId> receipt_id;
  pp::ExtArea ext;
};

/** A receipt of `terms`, signed. Refused: ids out of bounds, a bad service name or one twice, a lifetime out of bounds. */
Roe<ProviderReceipt> IssueProviderReceipt(ProviderReceiptTerms terms, const ProviderBytesSigner& sign);
/** A revoke of `account_id`'s receipts at `revoked_at`, signed. Refused: ids out of bounds, the provider's own account. */
Roe<ProviderReceiptRevoke> IssueProviderReceiptRevoke(const std::string& provider, const ProviderReceiptSigner& signer,
                                                      const std::string& account_id, int64_t revoked_at,
                                                      const ProviderBytesSigner& sign);
/** `receipt` signed as its fields are, unchecked (the vectors sign refused ones). */
Roe<ProviderReceipt> SignProviderReceipt(ProviderReceipt receipt, const ProviderBytesSigner& sign);
Roe<ProviderReceiptRevoke> SignProviderReceiptRevoke(ProviderReceiptRevoke revoke, const ProviderBytesSigner& sign);

/** The app renews a receipt once less than kProviderReceiptRenewBeforeMs is left of it. */
bool ProviderReceiptDueForRenewal(const ProviderReceipt& receipt, int64_t now_ms);

} // namespace pp::core
