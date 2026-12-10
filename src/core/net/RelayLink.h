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
 * `{peer_id, relay_id, addrs}`; unknown keys ignored. Unsigned: the relay's certificate, asked over Amp, proves
 * `relay_id` and `peer_id` before anything is signed for it.
 */
inline constexpr const char kRelayLinkPrefix[] = "pp-relay-v1:";
inline constexpr size_t kMaxRelayLinkAddrs = 4;
inline constexpr size_t kMaxRelayLinkAddrBytes = 256;
/** The encoded JSON at most: a QR code a phone reads easily. */
inline constexpr size_t kMaxRelayLinkJsonBytes = 1536;

struct NodeRelayLink {
  /** The PeerId Amp dials, and the one the relay's certificate must certify. */
  std::string peer_id;
  RelayId relay_id;
  /** Address hints, as RelayDialHints gives them. */
  std::vector<std::string> addrs;

  bool operator==(const NodeRelayLink&) const = default;
};

/**
 * `hints` as a relay at `peer_id` is dialled: each ending in `/p2p/<peer_id>` (one without a `/p2p/` part gets it);
 * one naming another PeerId, an empty one or one over 256 bytes is dropped, and the fifth on.
 */
std::vector<std::string> RelayDialHints(const std::string& peer_id, const std::vector<std::string>& hints);

/** `link` as text; its hints as RelayDialHints gives them. Refused: no PeerId, no relay id, or JSON over the bound. */
Roe<std::string> EncodeRelayLink(const NodeRelayLink& link);

/** The first link in `text` (a chat line may wrap it in words); an error when there is none or it does not read. */
Roe<NodeRelayLink> FindRelayLink(const std::string& text);

} // namespace pp::core
