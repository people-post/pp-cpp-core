#pragma once

#include "common/ExtArea.h"

#include <cstdint>
#include <string>
#include <vector>

namespace pp::core {

// What the relay's registry verifies: `domain ‖ 0x00 ‖ u8 4 ‖ LenUtf8(audience) ‖ fields ‖ ext area`, the audience the
// PeerId of the relay the call is for. Every builder answers empty bytes for an empty audience.

/**
 * `POST /v1/register/finish` (`pp-browser:relay-register`): the challenge, the account's typed signing key and typed
 * KEM key (standard base64 of the typed blobs the body carries as `public_key` and `kem_public_key_b64`), the
 * timestamp. Empty, too, for a key that is not a typed blob of its kind this build writes.
 *
 *   "pp-browser:relay-register" 00 ‖ u8 4 ‖ LenUtf8 audience ‖ LenUtf8 challenge
 *   ‖ LenBytes signing key (typed) ‖ LenBytes KEM key (typed) ‖ i64 timestamp ‖ ext area
 */
std::vector<uint8_t> BuildRegistrationSignBytes(const std::string& audience, const std::string& challenge,
                                                const std::string& typed_public_key_b64,
                                                const std::string& typed_kem_public_key_b64, int64_t timestamp,
                                                const pp::ExtArea& ext = {});

/** `POST /v1/profile/nickname` (`pp-browser:relay-profile`): `account_id`, `nickname`, `timestamp`. */
std::vector<uint8_t> BuildProfileUpdateSignBytes(const std::string& audience, const std::string& account_id,
                                                 const std::string& nickname, int64_t timestamp,
                                                 const pp::ExtArea& ext = {});

/**
 * `POST /v1/register/revoke` (`pp-browser:relay-revoke`): `account_id`, `registration_id`, `timestamp` — the
 * registration it removes by the id `register/finish` answered (a late revoke leaves a newer registration alone).
 */
std::vector<uint8_t> BuildAccountRevokeSignBytes(const std::string& audience, const std::string& account_id,
                                                 const std::string& registration_id, int64_t timestamp,
                                                 const pp::ExtArea& ext = {});

/** `POST /v1/mesh/heartbeat` (`pp-browser:relay-heartbeat`, a node): `account_id`, `peer_id`, `state`, `timestamp`. */
std::vector<uint8_t> BuildRelayHeartbeatSignBytes(const std::string& audience, const std::string& account_id,
                                                  const std::string& peer_id, const std::string& state,
                                                  int64_t timestamp, const pp::ExtArea& ext = {});

/**
 * `POST /api/llm/v1/token/renew` (`pp-browser:relay-llm-token`): `account_id`, `timestamp`
 * (`RenewBackendLlmTokenWithIdentity`).
 */
std::vector<uint8_t> BuildLlmTokenRenewSignBytes(const std::string& audience, const std::string& account_id,
                                                 int64_t timestamp, const pp::ExtArea& ext = {});

/**
 * `POST /v1/receipts/renew`, Amp `op: "receipt"` (`pp-browser:relay-receipt`, pp-specs PROVIDER_RECEIPT.md § Calls):
 * `account_id`, `timestamp`. The registrar answers a fresh provider receipt (core/net/certificate/ProviderReceipt.h).
 */
std::vector<uint8_t> BuildRelayReceiptRenewSignBytes(const std::string& audience, const std::string& account_id,
                                                     int64_t timestamp, const pp::ExtArea& ext = {});

/**
 * `POST /v1/invites/revoke`, Amp `op: "invite-revoke"` (`pp-browser:relay-invite-revoke`, pp-specs
 * NODE_RELAY_RECORDS.md § Revoke): the owner's `account_id`, `invitee_account_id`, `u8 delete_mail` (1: delete the
 * invitee's waiting mail now; 0: it stays fetchable until it expires), `timestamp`.
 */
std::vector<uint8_t> BuildRelayInviteRevokeSignBytes(const std::string& audience, const std::string& account_id,
                                                     const std::string& invitee_account_id, bool delete_mail,
                                                     int64_t timestamp, const pp::ExtArea& ext = {});

/**
 * Amp `op: "owner-status"` (`pp-browser:relay-owner-status`, pp-specs OWNER_STATUS.md): the owner's `account_id`,
 * `timestamp`.
 *
 *   "pp-browser:relay-owner-status" 00 ‖ u8 4 ‖ LenUtf8 audience ‖ LenUtf8 account_id ‖ i64 timestamp ‖ ext area
 */
std::vector<uint8_t> BuildRelayOwnerStatusSignBytes(const std::string& audience, const std::string& account_id,
                                                    int64_t timestamp, const pp::ExtArea& ext = {});

/**
 * Amp `op: "owner-members"` (`pp-browser:relay-owner-members`, pp-specs OWNER_STATUS.md): the owner's `account_id`,
 * `after` ("" for the first page, else the page before's `next_after`), `timestamp`.
 *
 *   "pp-browser:relay-owner-members" 00 ‖ u8 4 ‖ LenUtf8 audience ‖ LenUtf8 account_id ‖ LenUtf8 after ‖ i64 timestamp
 *   ‖ ext area
 */
std::vector<uint8_t> BuildRelayOwnerMembersSignBytes(const std::string& audience, const std::string& account_id,
                                                     const std::string& after, int64_t timestamp,
                                                     const pp::ExtArea& ext = {});

/**
 * Amp `op: "claim"` (`pp-browser:relay-claim`, pp-specs CLAIM.md): the claiming `account_id`, its typed signing key
 * (standard base64 of the typed blob the body carries as `public_key_b64`), the claim code's `secret` as written, the
 * relay certificate (standard base64, the body's `certificate_b64`), `timestamp`. Empty, too, for a key that is not a
 * typed signing key or a certificate that is not base64.
 *
 *   "pp-browser:relay-claim" 00 ‖ u8 4 ‖ LenUtf8 audience ‖ LenUtf8 account_id ‖ LenBytes signing key (typed)
 *   ‖ LenUtf8 secret ‖ LenBytes certificate ‖ i64 timestamp ‖ ext area
 */
std::vector<uint8_t> BuildRelayClaimSignBytes(const std::string& audience, const std::string& account_id,
                                              const std::string& typed_public_key_b64, const std::string& secret,
                                              const std::string& certificate_b64, int64_t timestamp,
                                              const pp::ExtArea& ext = {});

/**
 * Amp `op: "pay-quote"` (`pp-browser:relay-pay-quote`, pp-specs PAYMENT.md § The quote call): the account's typed
 * signing key (standard base64 of the typed blob the body carries as `public_key`; its hash is the account), `periods`
 * (1 to 12: a quote; 0: the status), `timestamp`. Empty, too, for a key that is not a typed signing key.
 *
 *   "pp-browser:relay-pay-quote" 00 ‖ u8 4 ‖ LenUtf8 audience ‖ LenBytes signing key (typed) ‖ u64 periods
 *   ‖ i64 timestamp ‖ ext area
 */
std::vector<uint8_t> BuildRelayPayQuoteSignBytes(const std::string& audience, const std::string& typed_public_key_b64,
                                                 uint64_t periods, int64_t timestamp, const pp::ExtArea& ext = {});

} // namespace pp::core
