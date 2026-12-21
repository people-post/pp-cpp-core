#pragma once

#include "core/net/RelayAudience.h"
#include "core/net/RelayPayment.h"
#include "core/net/RelayTransport.h"

#include "common/Error.h"
#include "common/Value.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The owner's view of its node relay (pp-specs contracts/relay/OWNER_STATUS.md): `owner-status`, a snapshot of the
 * node, and `owner-members`, who is registered. Signed calls over Amp only, answered to the account the relay's
 * certificate names as its owner and refused to any other with `owner_only`. They change nothing at the relay.
 *
 * Answers are data: times are Unix ms (UTC), sizes bytes; the app words what a person reads. A relay leaves out a key
 * whose value it cannot read now, so every such field is optional here, and a value this code does not know reads as
 * "not known".
 */

inline constexpr int64_t kRelayOwnerSchemaVersion = 1;
/** An `owner-members` page holds at most this many rows. */
inline constexpr size_t kRelayOwnerMembersPageMax = 100;

/** `reach.answer`: what the owner is told (pp-node home-node HN008). kNotKnown also for `not_known`. */
enum class RelayReachAnswer : uint8_t { kNotKnown, kDirect, kPublicNode, kNotReachable, kChecking };
/** `reach.path`: the mesh's verdict. kUnknown also for a value this code does not know. */
enum class RelayReachPath : uint8_t { kUnknown, kDirect, kMapped, kRelayed, kUnreachable };
/** `reach.reason`: why the path is not better. */
enum class RelayReachReason : uint8_t {
  kNotKnown,
  kNoRouterProtocol,
  kMappingRefused,
  kDoubleNat,
  kCarrierNat,
  kNoPublicNode,
  kProbeUnanswered,
  kForwardUnverified,
  kNoInboundSeen,
  kBlocked,
  kOutboundOnly,
};
/** `reach.basis`: what the verdict rests on (`none` is kNone; a value this code does not know, kNotKnown). */
enum class RelayReachBasis : uint8_t { kNotKnown, kProbed, kConfigured, kSeen, kNone };
/** `reach.mapping`: how the router's port was opened. */
enum class RelayReachMapping : uint8_t { kNotKnown, kUpnp, kNatPmp, kPcp };

/**
 * The wire names ("direct", "public_node", ...). RelayReachAnswer::kNotKnown is "not_known" and RelayReachPath::kUnknown
 * "unknown" (values of their own on the wire); every other kNotKnown is "", which a writer leaves out.
 */
std::string_view RelayReachAnswerName(RelayReachAnswer answer);
std::string_view RelayReachPathName(RelayReachPath path);
std::string_view RelayReachReasonName(RelayReachReason reason);
std::string_view RelayReachBasisName(RelayReachBasis basis);
std::string_view RelayReachMappingName(RelayReachMapping mapping);

/** `owner-status`'s `reach`: how the node can be reached from outside. */
struct RelayOwnerReach {
  RelayReachAnswer answer = RelayReachAnswer::kNotKnown;
  RelayReachPath path = RelayReachPath::kUnknown;
  std::optional<RelayReachReason> reason;
  RelayReachBasis basis = RelayReachBasis::kNotKnown;
  std::optional<RelayReachMapping> mapping;
  /** The last proof from outside that the node is reached (direct and mapped only). */
  std::optional<int64_t> evidence_at;

  bool operator==(const RelayOwnerReach&) const = default;
};

/** `owner-status`'s `in_use`: totals, never one account's. */
struct RelayOwnerInUse {
  /** Registrations held, the owner's included. */
  std::optional<uint64_t> accounts;
  std::optional<uint64_t> messages_held;
  std::optional<uint64_t> calls_now;
  /** Since 00:00 UTC. */
  std::optional<uint64_t> calls_today;
  /** Since 00:00 UTC. */
  std::optional<uint64_t> relayed_bytes_today;

  bool operator==(const RelayOwnerInUse&) const = default;
};

/** `owner-status`'s `store` (absent on a relay without a store). */
struct RelayOwnerStore {
  std::optional<bool> on;
  std::optional<bool> full;
  std::optional<uint64_t> blobs;
  /** Held now. */
  std::optional<uint64_t> bytes;
  /** What the store may hold. */
  std::optional<uint64_t> budget_bytes;

  bool operator==(const RelayOwnerStore&) const = default;
};

/** `owner-status`'s answer. */
struct RelayOwnerStatus {
  /** When the relay built the answer. */
  int64_t checked_at = 0;
  /** The node's version, as text. */
  std::optional<std::string> version;
  /** When the node's process started (the app works out how long it has been up). */
  std::optional<int64_t> started_at;
  /** A service the node registers with refused its version as too old, and no such call has gone through since. */
  std::optional<bool> update_due;
  /** When the relay stops, when its provider has said so (the end notice). */
  std::optional<int64_t> ends_at;
  std::optional<RelayOwnerReach> reach;
  std::optional<RelayOwnerInUse> in_use;
  std::optional<RelayOwnerStore> store;

  bool operator==(const RelayOwnerStatus&) const = default;
};

/** `owner-members`' `standing` (NODE_RELAY_RECORDS.md § Membership). */
enum class RelayMemberStanding : uint8_t { kNotKnown, kOwner, kMember, kRevoked };
/** `revoked_why`: `removed` (the owner's revoke or the operator's removal) or `previous_owner`. */
enum class RelayRevokedWhy : uint8_t { kNotKnown, kRemoved, kPreviousOwner };
std::string_view RelayMemberStandingName(RelayMemberStanding standing);
std::string_view RelayRevokedWhyName(RelayRevokedWhy why);

/** One registration the relay holds. */
struct RelayOwnerMember {
  std::string account_id;
  RelayMemberStanding standing = RelayMemberStanding::kNotKnown;
  /** kRevoked: why. */
  std::optional<RelayRevokedWhy> revoked_why;
  /** When the relay admitted the account, by its own clock. */
  std::optional<int64_t> registered_at;
  /** When the registration ends unless it is renewed. */
  std::optional<int64_t> expires_at;
  /**
   * On a relay with a price, for every account but the owner: what `pay-quote` with `periods` 0 would answer that
   * account (its `schema_version` and `membership` aside). None when absent or when it does not read.
   */
  std::optional<RelayPayQuote> payment;

  bool operator==(const RelayOwnerMember&) const = default;
};

/** One `owner-members` page: at most 100 rows in the order of `account_id`. */
struct RelayOwnerMembersPage {
  int64_t checked_at = 0;
  std::vector<RelayOwnerMember> members;
  /** The next page's `after`; empty on the last page. A list that changes between pages is read again from the start. */
  std::string next_after;

  bool operator==(const RelayOwnerMembersPage&) const = default;
};

/**
 * Reads `owner-status`'s answer: `schema_version` 1 (missing: an error; above: AppError::NewerFormat) and
 * `checked_at`; every other key as it is there, a value of the wrong type as absent. Unknown keys are ignored.
 */
Roe<RelayOwnerStatus> RelayOwnerStatusFromJson(const Object& json);
/** The answer's JSON, as a relay writes it (a serving node, tests): absent fields are left out. */
Object RelayOwnerStatusToJson(const RelayOwnerStatus& status);
/**
 * Reads one `owner-members` page, as RelayOwnerStatusFromJson reads its answer. A row without an `account_id` is left
 * out; a row's other fields as there.
 */
Roe<RelayOwnerMembersPage> RelayOwnerMembersPageFromJson(const Object& json);
/** The page's JSON, as a relay writes it. */
Object RelayOwnerMembersPageToJson(const RelayOwnerMembersPage& page);

/**
 * The owner's calls to its node relay, over a transport to it (Amp's `/pp/rpc/relay/1.0.0`). `owner_account_id` is
 * the owner's account, `sign` its account key; the audience is the relay's (RelayPins::AudienceFor). Blocking: a
 * worker thread. Each call's errors: no answer; `owner_only` typed (IsOwnerOnly: this account is not the relay's
 * owner, or the relay names none); `relay_upgrade_required` typed (NoteRelayRefusal: a relay from before these calls);
 * any other refusal; an answer that does not read.
 */
class RelayOwnerClient {
public:
  RelayOwnerClient(std::shared_ptr<IRelayTransport> transport, std::shared_ptr<IRelayAudience> audience,
                   std::string owner_account_id, RelayAuthSigner sign);

  /** `owner-status`, signed at `timestamp`. */
  Roe<RelayOwnerStatus> Status(int64_t timestamp);
  /** One `owner-members` page: `after` "" for the first, else the page before's `next_after`. */
  Roe<RelayOwnerMembersPage> Members(const std::string& after, int64_t timestamp);

private:
  /** The answer's object, or what refused it. */
  Roe<Object> Read(std::string_view op, const Roe<RelayAnswer>& answer);

  std::shared_ptr<IRelayTransport> transport_;
  std::shared_ptr<IRelayAudience> audience_;
  std::string owner_account_id_;
  RelayAuthSigner sign_;
};

} // namespace pp::core
