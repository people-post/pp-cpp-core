#pragma once

#include "core/people/ContactTypes.h"
#include "core/people/PeerCards.h"

#include <optional>
#include <string>
#include <vector>

namespace pp::core {

/** True when value is a full Account ID (`account:…`). */
bool IsAccountIdentityValue(const std::string& value);

/** First matching id of kind (primary preferred). */
std::string PrimaryIdOfKind(const Contact& contact, mesh::ContactIdKind kind);

/** The id every screen seeds a contact's letter-avatar colour with: account, else peer, else the contact id. */
std::string ContactAvatarStableId(const Contact& contact);

std::optional<std::string> ContactAccountId(const Contact& contact);

/** The Account ID on a directory hit (its `account_id`, else its primary Account id). */
std::optional<std::string> PrimaryAccountIdFromHit(const mesh::DirectoryHit& hit);

/** Preferred PeerId from a contact (newest directory endpoint, else first PeerId / multiaddr). */
std::string PeerIdFromContact(const Contact& contact);

/** All device Peer IDs on a contact (directory endpoints + PeerId ids + multiaddrs). */
std::vector<std::string> PeerIdsFromContact(const Contact& contact);

/** True if peer_id appears as ContactIdKind::PeerId on any contact. */
bool IsContactPeerId(const std::vector<Contact>& contacts, const std::string& peer_id);

/** Where a contact receives mail: its relays, preferred first, and whether a card said so. */
struct ContactRelayList {
  std::vector<std::string> origins;
  /** The same relays with the PeerId the card (or the QR locator) names for each. */
  std::vector<AccountCardRelay> relays;
  /** The list is its account's newest kept card's; else the QR locator's origin, or nothing known. */
  bool from_card = false;
};

/**
 * A contact's relays: the newest account card kept for its account (`kept`, KeptRelays) once one is — its list even
 * when empty (the mesh only) — else the origin its QR locator gave (`locator_relay`), else none.
 */
ContactRelayList ContactRelays(const Contact& contact, const std::optional<PeerCardRecord>& kept);

} // namespace pp::core
