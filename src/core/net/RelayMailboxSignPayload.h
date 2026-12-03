#pragma once

#include "core/net/RelayApiSignPayload.h"

#include "common/ExtArea.h"

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {

/**
 * The mailbox's signed bytes (pp-specs contracts/relay/PROTOCOL.md § `relay-api` ops; release-compatibility
 * SIGNED_FORMATS § 2.8): the relay-api ops a relay's mailbox serves, from plain fields, so a relay that checks them
 * (pp-node-plus) and a client that signs them build the same bytes. Each is
 *
 *   "pp-browser:relay-api" 00 ‖ u8 4 ‖ LenUtf8 audience ‖ u8 op ‖ i64 timestamp ‖ …the op's fields… ‖ ext area
 *
 * `audience` is the relay's transport PeerId. Empty for an empty audience.
 */

/** `send` (op 0): who to whom, the stream and its index key. The sealed record and the hints are not signed. */
std::vector<uint8_t> BuildMailboxSendSignBytes(const std::string& audience, const std::string& sender_account_id,
                                               const std::string& recipient_account_id, const std::string& stream_id,
                                               uint64_t index_key, int64_t timestamp, const pp::ExtArea& ext = {});

/** `poll_inbox` (op 1): the requester and its cursor (`""` when none). `watch` signs the same bytes. */
std::vector<uint8_t> BuildMailboxPollSignBytes(const std::string& audience, const std::string& requester_account_id,
                                               const std::string& cursor, int64_t timestamp,
                                               const pp::ExtArea& ext = {});

/** `ack_inbox` (op 5): the requester and the cursor it has handled. */
std::vector<uint8_t> BuildMailboxAckSignBytes(const std::string& audience, const std::string& requester_account_id,
                                              const std::string& cursor, int64_t timestamp,
                                              const pp::ExtArea& ext = {});

/** `clear_inbox` (op 6): the requester and the time before which it clears, as the request's ISO-8601 text. */
std::vector<uint8_t> BuildMailboxClearSignBytes(const std::string& audience, const std::string& requester_account_id,
                                                const std::string& before_created_at, int64_t timestamp,
                                                const pp::ExtArea& ext = {});

/** `stream_history`'s fields (op 2): one sender's stream in the requester's mailbox, by index key. */
struct MailboxStreamHistoryFields {
  std::string requester_account_id;
  std::string sender_account_id;
  std::string stream_id;
  std::optional<uint64_t> min_index_key;
  std::optional<uint64_t> max_index_key;
  uint64_t limit = 0;
  /** `order` "desc" (signed as 1); "asc" or none is 0. */
  bool descending = false;
};

/** `stream_history` (op 2): `… ‖ u8 flags (0x01 min, 0x02 max) ‖ [u64 min] ‖ [u64 max] ‖ u64 limit ‖ u8 order`. */
std::vector<uint8_t> BuildMailboxStreamHistorySignBytes(const std::string& audience,
                                                        const MailboxStreamHistoryFields& fields, int64_t timestamp,
                                                        const pp::ExtArea& ext = {});

} // namespace pp::core
