#pragma once

#include "core/crypto/RelayId.h"

#include "common/Error.h"
#include "common/ExtArea.h"

#include <cstddef>
#include <cstdint>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The account card's `owned_relays` entry (pp-specs contracts/relay/CARD_ENTRIES.md § owned_relays; node-relay NR011):
 * the relays the account owns, its half of ownership. The relay's half is its certificate's `owner` entry
 * (lib/net/certificate/RelayOwnership.h); both must agree.
 *
 *   value = u8 n ‖ n × 32 bytes relay id         1 ≤ n ≤ 8, distinct
 *
 * Non-critical: a reader that does not know it skips and keeps it, so the card's signature still verifies.
 */
inline constexpr uint16_t kOwnedRelaysEntryType = 0x0003;
/** A card lists at most this many owned relays. */
inline constexpr size_t kMaxOwnedRelays = 8;

/** The relays an extension area's `owned_relays` entry lists, in its order; none when it has no entry. */
Roe<std::vector<RelayId>> ReadOwnedRelays(const pp::ExtArea& ext);
/**
 * `ext` with its `owned_relays` entry set to `relays` (its other entries kept); an empty list removes the entry.
 * Refused: more than 8, a relay twice or a relay id that names none.
 */
Roe<pp::ExtArea> WithOwnedRelays(const pp::ExtArea& ext, const std::vector<RelayId>& relays);

} // namespace pp::core
