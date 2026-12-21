#pragma once

#include "common/Error.h"
#include "common/ValueJson.h"

#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/** The relay calls' names (pp-specs contracts/relay/AMP.md § Frames): an op over Amp, a path over HTTPS. */
namespace relay_op {
inline constexpr std::string_view kSend = "send";
inline constexpr std::string_view kPollInbox = "poll_inbox";
inline constexpr std::string_view kAckInbox = "ack_inbox";
inline constexpr std::string_view kClearInbox = "clear_inbox";
inline constexpr std::string_view kStreamHistory = "stream_history";
/** Unsigned: the relay's id and certificate (`GET /v1/relay-identity` over HTTPS). */
inline constexpr std::string_view kRelayIdentity = "relay_identity";
/** Registration (pp-specs contracts/relay/PROTOCOL.md): its challenge, the signed finish, the nickname, the revoke. */
inline constexpr std::string_view kRegisterStart = "register_start";
inline constexpr std::string_view kRegister = "register";
inline constexpr std::string_view kProfile = "profile";
inline constexpr std::string_view kRevoke = "revoke";
/**
 * The provider receipt (pp-specs PROVIDER_RECEIPT.md § Calls), at a relay that is its provider's registrar: the
 * account's signed renewal, and a revoke record (unsigned: the record signs itself).
 */
inline constexpr std::string_view kReceipt = "receipt";
inline constexpr std::string_view kReceiptRevoke = "receipt-revoke";
/**
 * Claiming a new node (pp-specs CLAIM.md), over Amp only: its request card (unsigned), and the signed claim with the
 * certificate the app made.
 */
inline constexpr std::string_view kClaimRequest = "claim_request";
inline constexpr std::string_view kClaim = "claim";
/** A node relay's owner ends an invite (pp-specs NODE_RELAY_RECORDS.md § Revoke), over Amp. */
inline constexpr std::string_view kInviteRevoke = "invite-revoke";
/**
 * A node relay's offer (NODE_RELAY_RECORDS.md § Offer): `offers` (unsigned; `GET /v1/offers` over HTTPS) and the
 * owner's `offer-set` (unsigned: the offer signs itself; Amp only).
 */
inline constexpr std::string_view kOffers = "offers";
inline constexpr std::string_view kOfferSet = "offer-set";
/** A provider's end notice for its relay (NODE_RELAY_RECORDS.md § The end notice): unsigned (it signs itself); Amp only. */
inline constexpr std::string_view kEndSet = "end-set";
/** Paying a relay (pp-specs PAYMENT.md § The quote call): the account's signed quote or status, Amp only. */
inline constexpr std::string_view kPayQuote = "pay-quote";
/** A node relay's owner reads its relay (pp-specs OWNER_STATUS.md): signed, Amp only, the owner only. */
inline constexpr std::string_view kOwnerStatus = "owner-status";
inline constexpr std::string_view kOwnerMembers = "owner-members";
} // namespace relay_op

/**
 * A relay's answer to one call: its status and its JSON body as text, with the refusal's `code` in the body as over
 * HTTPS (pp-specs contracts/relay/PROTOCOL.md § Refusals; one table for both bindings).
 */
struct RelayAnswer {
  long status = 0;
  std::string body;
};

/**
 * How a relay's calls reach it: HTTPS (HttpRelayTransport) or Amp's `/pp/rpc/relay/1.0.0`. A call is its op and the
 * HTTPS request's JSON body, already signed: the same bytes on both bindings (AMP.md § Frames). Blocking: worker
 * threads only.
 */
class IRelayTransport {
public:
  virtual ~IRelayTransport() = default;
  /**
   * The relay's answer, whatever its status; an error when there is none (no relay configured, unreachable, timed
   * out, an op this binding does not carry).
   */
  virtual Roe<RelayAnswer> Call(std::string_view op, const Object& body) = 0;
};

} // namespace pp::core
