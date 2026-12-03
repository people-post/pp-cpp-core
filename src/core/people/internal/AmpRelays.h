#pragma once

#include "core/crypto/RelayId.h"

#include "common/Error.h"
#include "common/ExtArea.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The account card's `amp_relays` and `delivery` entries (pp-specs contracts/relay/CARD_ENTRIES.md; node-relay NR004,
 * NR009): the relays the account receives on that have no `https://` address (pp-node-plus relays, reached over Amp),
 * and how contacts deliver to it. Both non-critical: a reader that does not know them skips and keeps them, so the
 * card's signature still verifies.
 *
 *   amp_relays  value = u8 n ‖ n × ( 32 bytes relay id ‖ u8 h ‖ h × LenUtf8 address hint )
 *               1 ≤ n ≤ 4, distinct relay ids; 0 ≤ h ≤ 4 hints, each at most 256 bytes (a multiaddr; usually ending
 *               in /p2p/<the relay's PeerId>)
 *   delivery    value = u8 mode    0 first (the default), 1 all; an unknown mode reads as first
 */
inline constexpr uint16_t kAmpRelaysEntryType = 0x0001;
inline constexpr uint16_t kDeliveryEntryType = 0x0002;
inline constexpr size_t kMaxAmpRelays = 4;
inline constexpr size_t kMaxAmpRelayHints = 4;
inline constexpr size_t kMaxAmpRelayHintBytes = 256;

/** One relay of `amp_relays`: its id, and where to dial it (hints; its certificate, not a hint, says who it is). */
struct AmpRelay {
  RelayId relay_id;
  std::vector<std::string> hints;

  bool operator==(const AmpRelay&) const = default;
};

/** How contacts deliver to the account (NR009). */
enum class DeliveryMode : uint8_t {
  /** A contact's send goes to the first relay that takes it, and a copy to the first healthy Amp relay. */
  First = 0,
  /** To every relay; only the first copy accepted carries the push hints. */
  All = 1,
};

/** The relays an extension area's `amp_relays` entry lists, in its order; none when it has no entry. */
Roe<std::vector<AmpRelay>> ReadAmpRelays(const pp::ExtArea& ext);
/**
 * `ext` with its `amp_relays` entry set to `relays` (its other entries kept); an empty list removes the entry.
 * Refused: more than 4, a relay twice, a relay id that names none, more than 4 hints or one over 256 bytes.
 */
Roe<pp::ExtArea> WithAmpRelays(const pp::ExtArea& ext, const std::vector<AmpRelay>& relays);

/** The account's delivery mode: First when the area has no `delivery` entry, or one this build does not know. */
DeliveryMode ReadDeliveryMode(const pp::ExtArea& ext);
/** `ext` with its `delivery` entry for `mode`; First removes it (no entry means first). */
Roe<pp::ExtArea> WithDeliveryMode(const pp::ExtArea& ext, DeliveryMode mode);

} // namespace pp::core
