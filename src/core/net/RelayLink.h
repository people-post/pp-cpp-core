#pragma once

#include "core/crypto/RelayId.h"

#include "common/Error.h"

#include <cstddef>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The node relay link (pp-specs contracts/relay/LINK.md): how a relay with no `https://` address, a node's relay
 * reached over Amp, is handed to someone in a QR code or a chat line. `pp-relay-v1:` and base64url (unpadded) JSON
 * `{peer_id, relay_id, relays, addrs}`; unknown keys ignored. Unsigned: the relay's certificate, asked over Amp, proves
 * `relay_id` and `peer_id` before anything is signed for it.
 */
inline constexpr const char kRelayLinkPrefix[] = "pp-relay-v1:";
inline constexpr size_t kMaxRelayLinkAddrs = 4;
inline constexpr size_t kMaxRelayLinkAddrBytes = 256;
inline constexpr size_t kMaxRelayLinkRelays = 4;
/** The encoded JSON at most: a QR code a phone reads easily. */
inline constexpr size_t kMaxRelayLinkJsonBytes = 1536;
/** The QR form's addresses and relays at most (the text form carries all). */
inline constexpr size_t kMaxRelayLinkQrAddrs = 2;
inline constexpr size_t kMaxRelayLinkQrRelays = 2;

/** Where a link (or a claim code) is written: text (a chat, a copy) carries all, a QR code 2 addresses and 2 relays. */
enum class RelayLinkForm { kText, kQr };

struct NodeRelayLink {
  /** The PeerId Amp dials, and the one the relay's certificate must certify. */
  std::string peer_id;
  RelayId relay_id;
  /** Address hints, as RelayDialHints gives them: best first. */
  std::vector<std::string> addrs;
  /** PeerIds of relays holding the node's reservations, as RelayLinkRelays gives them: best first. */
  std::vector<std::string> relays;

  bool operator==(const NodeRelayLink&) const = default;
};

/**
 * `hints` as a relay at `peer_id` is dialled: each ending in `/p2p/<peer_id>` (one without a `/p2p/` part gets it);
 * one naming another PeerId, an empty one or one over 256 bytes is dropped, and the fifth on.
 */
std::vector<std::string> RelayDialHints(const std::string& peer_id, const std::vector<std::string>& hints);

/**
 * `relays` as a link carries them for the node at `peer_id`: one that is not a PeerId, is `peer_id` itself or repeats
 * an earlier one is dropped, and the fifth on.
 */
std::vector<std::string> RelayLinkRelays(const std::string& peer_id, const std::vector<std::string>& relays);

/**
 * `link` as text (LINK.md § Writing it): its relays (RelayLinkRelays), then its addresses (RelayDialHints) in order,
 * each only while the JSON stays within 1536 bytes; the QR form at most 2 of each. `relays` is left out when there is
 * none, so a link without them is written as before. Refused: no PeerId, no relay id, or JSON over the bound without
 * any address.
 */
Roe<std::string> EncodeRelayLink(const NodeRelayLink& link, RelayLinkForm form = RelayLinkForm::kText);

/** The first link in `text` (a chat line may wrap it in words); an error when there is none or it does not read. */
Roe<NodeRelayLink> FindRelayLink(const std::string& text);

} // namespace pp::core
