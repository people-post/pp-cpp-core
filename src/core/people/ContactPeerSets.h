#pragma once

#include "core/people/ContactTypes.h"

#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pp::core {

/**
 * The address book read as PeerIds and accounts, in plain strings: what a caller needs from contacts to choose hops
 * and relays and to say who may learn this device's addresses. Nothing here names a network word; the caller puts the
 * sets into its own.
 */

/**
 * All PeerId values from contacts (for provider admission), each once, in the contacts' order.
 * Deprecated: it reads only the contacts' own ids, not a kept card's devices; it goes at the next major version.
 */
std::vector<std::string> ContactPeerIds(const std::vector<Contact>& contacts);

/**
 * The PeerIds of contacts marked Friendly: a relay there is trusted with both ends' addresses.
 * Deprecated: it reads only the contacts' own ids, not a kept card's devices; it goes at the next major version.
 */
std::unordered_set<std::string> FriendlyPeerIds(const std::vector<Contact>& contacts);

/** A contact as a hop: its PeerId, and its addresses that name that PeerId (all of its addresses when none does). */
using ContactHopRow = std::pair<std::string, std::vector<std::string>>;

/**
 * One row per contact that is not Blocked and has a PeerId (PeerIdFromContact), in the contacts' order; a PeerId
 * already seen is not repeated.
 */
std::vector<ContactHopRow> ContactHopRows(const std::vector<Contact>& contacts);

/** Who in the address book may learn this device's addresses: device PeerIds and account ids alike. */
struct ContactDisclosureSets {
  /** Saved contacts (not Blocked). */
  std::unordered_set<std::string> contacts;
  /** Contacts marked Friendly (a subset of `contacts`). */
  std::unordered_set<std::string> friendly;
  /** Blocked contacts: never told. */
  std::unordered_set<std::string> blocked;
};

/**
 * Each contact's device PeerIds and identity values (account ids) go to `contacts`, and to `friendly` when it is
 * marked Friendly, or only to `blocked` when it is Blocked. `own_devices`: our own account's other devices, as trusted
 * as a Friendly contact.
 * Deprecated: it reads only the contacts' own ids, not a kept card's devices; it goes at the next major version.
 */
ContactDisclosureSets BuildContactDisclosureSets(const std::vector<Contact>& contacts,
                                                 const std::vector<std::string>& own_devices = {});

} // namespace pp::core
