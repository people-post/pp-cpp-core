#pragma once

#include "core/net/RelayLink.h"

#include "common/Error.h"

#include <cstddef>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * A node's claim code (pp-specs contracts/relay/CLAIM.md § The claim code): what a new node shows in its first run so
 * a person's app can claim it. `pp-node-claim-v1:` and base64url (unpadded) JSON `{peer_id, secret, relays, addrs}`;
 * unknown keys ignored. Not a relay link: an unclaimed node has no relay id yet. Its size, fitting and QR form are a
 * link's (RelayLink.h).
 */
inline constexpr const char kNodeClaimPrefix[] = "pp-node-claim-v1:";
/** The claim secret's random bytes; written base64url unpadded, 22 characters. */
inline constexpr size_t kNodeClaimSecretBytes = 16;

struct NodeClaimCode {
  /** The node's PeerId: what the app dials, and the audience of `claim`. */
  std::string peer_id;
  /** The one-time claim secret, as written in the code (NewNodeClaimSecret). */
  std::string secret;
  /** Address hints, as a link's (RelayDialHints). */
  std::vector<std::string> addrs;
  /** Relay PeerIds, as a link's (RelayLinkRelays). */
  std::vector<std::string> relays;

  bool operator==(const NodeClaimCode&) const = default;
};

/** A new claim secret: 16 random bytes, base64url unpadded. */
std::string NewNodeClaimSecret();
/** `secret` is a claim secret's written form: base64url unpadded of exactly 16 bytes. */
bool IsNodeClaimSecret(const std::string& secret);

/**
 * `code` as text, written as a link is (EncodeRelayLink: relays, then addresses while the JSON fits; the QR form 2 of
 * each). Refused: no PeerId, or a secret that is not a claim secret's form.
 */
Roe<std::string> EncodeNodeClaimCode(const NodeClaimCode& code, RelayLinkForm form = RelayLinkForm::kText);

/**
 * The first claim code in `text`, read as a link is. Refused: none, it does not decode, is not a JSON object, has no
 * `peer_id`, or its `secret` is missing or not 16 bytes.
 */
Roe<NodeClaimCode> FindNodeClaimCode(const std::string& text);

/**
 * The node's link once it is claimed as `relay_id`, from its claim code's `peer_id`, `addrs` and `relays`: what the app
 * keeps when its `claim` answer was lost and `relay_identity` shows the claim took (CLAIM.md § A lost answer).
 */
NodeRelayLink NodeClaimLink(const NodeClaimCode& code, const RelayId& relay_id);

} // namespace pp::core
