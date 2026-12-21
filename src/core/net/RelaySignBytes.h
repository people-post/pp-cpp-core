#pragma once

#include "core/crypto/SignedBytes.h"

#include "common/ExtArea.h"

#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core {

/**
 * Every signed relay call's bytes, one layout for every domain at one sign version:
 *
 *   domain ‖ 0x00 ‖ u8 4 ‖ LenUtf8(audience) ‖ …the domain's fields… ‖ ext area
 *
 * The audience is the PeerId of the relay the call is for (its certificate's transport key). The body names the version
 * as `sign_version` (read first by the relay: an older one answers 426 `client_upgrade_required`, a newer one 400
 * `relay_upgrade_required`), the extension area's entries as `ext_b64` (left out when empty), and carries a typed
 * signature (`SignRelayCommand`, core/net/RelayAudience.h). No `signature_alg`: the typed blobs name their algorithm.
 */
inline constexpr uint8_t kRelaySignVersion = 4;

// Frozen wire values: released peers verify these exact bytes, so they keep their historical text (an app's former
// name); never change them.
inline constexpr char kRelayRegisterDomain[] = "pp-browser:relay-register";
inline constexpr char kRelayRevokeDomain[] = "pp-browser:relay-revoke";
inline constexpr char kRelayProfileDomain[] = "pp-browser:relay-profile";
inline constexpr char kRelayProfileIconDomain[] = "pp-browser:relay-profile-icon";
inline constexpr char kRelayHeartbeatDomain[] = "pp-browser:relay-heartbeat";
inline constexpr char kRelayLlmTokenDomain[] = "pp-browser:relay-llm-token";
inline constexpr char kRelayLockerPutDomain[] = "pp-browser:relay-locker-put";
inline constexpr char kRelayBlobPresignDomain[] = "pp-browser:relay-blob-presign";
inline constexpr char kRelayBlobRetainDomain[] = "pp-browser:relay-blob-retain";
inline constexpr char kRelayBlobDeleteDomain[] = "pp-browser:relay-blob-delete";
inline constexpr char kRelayFileStartDomain[] = "pp-browser:relay-file-start";
inline constexpr char kRelayFilePartDomain[] = "pp-browser:relay-file-part";
inline constexpr char kRelayFileStatusDomain[] = "pp-browser:relay-file-status";
inline constexpr char kRelayFileCompleteDomain[] = "pp-browser:relay-file-complete";
inline constexpr char kRelayFileDeleteDomain[] = "pp-browser:relay-file-delete";
inline constexpr char kRelayFileListDomain[] = "pp-browser:relay-file-list";
inline constexpr char kRelayApiDomain[] = "pp-browser:relay-api";
/**
 * A provider's registrar renews an account's provider receipt (pp-specs PROVIDER_RECEIPT.md § Calls): `account_id,
 * timestamp`. Not in relay_sign_vectors.json yet (the receipt's own vectors are provider_receipt_vectors.json).
 */
inline constexpr char kRelayReceiptDomain[] = "pp-browser:relay-receipt";
/**
 * A node relay's owner ends an invite (pp-specs NODE_RELAY_RECORDS.md § Revoke): `account_id` (the owner),
 * `invitee_account_id`, `u8 delete_mail`, `timestamp`. Not in relay_sign_vectors.json yet.
 */
inline constexpr char kRelayInviteRevokeDomain[] = "pp-browser:relay-invite-revoke";
/**
 * A person's app claims a new node (pp-specs CLAIM.md § `claim`): `account_id` (the owner), the account's typed
 * signing key, the claim code's `secret`, the relay certificate the app signed, `timestamp`. Its vectors are
 * relay_link_vectors.json's, not relay_sign_vectors.json's.
 */
inline constexpr char kRelayClaimDomain[] = "pp-browser:relay-claim";
/**
 * An account asks a priced relay for a quote, or its status (pp-specs PAYMENT.md § The quote call): its typed ML-DSA
 * key, `u64 periods` (0: the status), `timestamp`. Its vectors are node_relay_vectors.json's.
 */
inline constexpr char kRelayPayQuoteDomain[] = "pp-browser:relay-pay-quote";
/**
 * A node relay's owner reads its relay (pp-specs OWNER_STATUS.md): `owner-status` (account_id, the owner; timestamp)
 * and `owner-members` (account_id, the owner; LenUtf8 after; timestamp). Their vectors are node_relay_vectors.json's.
 */
inline constexpr char kRelayOwnerStatusDomain[] = "pp-browser:relay-owner-status";
inline constexpr char kRelayOwnerMembersDomain[] = "pp-browser:relay-owner-members";

/**
 * The store (pp-specs contracts/relay/STORE.md § The calls), at a node relay with the store: `store-hold` (account_id,
 * 33 bytes blob id, u64 byte_length, i64 until, u8 read, timestamp), `store-release` (account_id, blob id, timestamp),
 * `store-list` (account_id, LenUtf8 after, u64 limit, timestamp), and the bulk protocol's signed opens `put` and `get`
 * (account_id, blob id, timestamp). Their vectors are node_relay_vectors.json's.
 */
inline constexpr char kRelayStoreHoldDomain[] = "pp-browser:relay-store-hold";
inline constexpr char kRelayStoreReleaseDomain[] = "pp-browser:relay-store-release";
inline constexpr char kRelayStoreListDomain[] = "pp-browser:relay-store-list";
inline constexpr char kRelayStorePutDomain[] = "pp-browser:relay-store-put";
inline constexpr char kRelayStoreGetDomain[] = "pp-browser:relay-store-get";

/** Every domain a relay call is signed in (the vector file, relay_sign_vectors.json, covers each). */
inline constexpr const char* kRelaySignDomains[] = {
    kRelayRegisterDomain,   kRelayRevokeDomain,       kRelayProfileDomain,    kRelayProfileIconDomain,
    kRelayHeartbeatDomain,  kRelayLlmTokenDomain,     kRelayLockerPutDomain,  kRelayBlobPresignDomain,
    kRelayBlobRetainDomain, kRelayBlobDeleteDomain,   kRelayFileStartDomain,  kRelayFilePartDomain,
    kRelayFileStatusDomain, kRelayFileCompleteDomain, kRelayFileDeleteDomain, kRelayFileListDomain,
    kRelayApiDomain,
};

/** Appends one call's fields after the header (the area is appended after them). */
using RelayCallFields = std::function<void(SignedBytesWriter&)>;

/**
 * One call's signed bytes: the header for `audience`, `fields`, then `ext`. Empty when `audience` is empty: no call is
 * signed for no relay.
 */
std::vector<uint8_t> BuildRelayCallBytes(std::string_view domain, const std::string& audience, const pp::ExtArea& ext,
                                         const RelayCallFields& fields);

/** The version byte of a signed relay call's bytes (the byte after the domain's NUL); -1 when there is none. */
int RelaySignVersionOf(const std::vector<uint8_t>& bytes);

/** `bytes` end with `ext`'s area form (`SignRelayCommand` checks the area it sends is the one signed). */
bool RelayCallBytesEndWith(const std::vector<uint8_t>& bytes, const pp::ExtArea& ext);

} // namespace pp::core
