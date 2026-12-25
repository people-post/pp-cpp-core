#include "core/people/ContactPeerSets.h"

#include "core/people/ContactIdentity.h"
#include "core/types/MultiaddrPeerId.h"

namespace pp::core {

std::vector<std::string> ContactPeerIds(const std::vector<Contact>& contacts) {
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  for (const Contact& contact : contacts) {
    for (const std::string& peer_id : PeerIdsFromContact(contact)) {
      if (peer_id.empty() || !seen.insert(peer_id).second) {
        continue;
      }
      out.push_back(peer_id);
    }
  }
  return out;
}

std::unordered_set<std::string> FriendlyPeerIds(const std::vector<Contact>& contacts) {
  std::unordered_set<std::string> friendly;
  for (const Contact& contact : contacts) {
    if (contact.trust != TrustLevel::Friendly) {
      continue;
    }
    for (const std::string& peer_id : PeerIdsFromContact(contact)) {
      friendly.insert(peer_id);
    }
  }
  friendly.erase("");
  return friendly;
}

std::vector<ContactHopRow> ContactHopRows(const std::vector<Contact>& contacts) {
  std::vector<ContactHopRow> rows;
  std::unordered_set<std::string> seen;
  for (const Contact& contact : contacts) {
    if (contact.trust == TrustLevel::Blocked) {
      continue;
    }
    std::string peer_id = PeerIdFromContact(contact);
    if (peer_id.empty() || !seen.insert(peer_id).second) {
      continue;
    }
    std::vector<std::string> addresses;
    for (const std::string& multiaddr : contact.multiaddrs) {
      if (PeerIdFromMultiaddr(multiaddr) == peer_id) {
        addresses.push_back(multiaddr);
      }
    }
    if (addresses.empty()) {
      addresses = contact.multiaddrs;
    }
    rows.emplace_back(std::move(peer_id), std::move(addresses));
  }
  return rows;
}

ContactDisclosureSets BuildContactDisclosureSets(const std::vector<Contact>& contacts,
                                                 const std::vector<std::string>& own_devices) {
  ContactDisclosureSets sets;
  for (const std::string& peer_id : own_devices) {
    if (!peer_id.empty()) {
      sets.contacts.insert(peer_id);
      sets.friendly.insert(peer_id);
    }
  }
  for (const Contact& contact : contacts) {
    std::vector<std::string> keys = PeerIdsFromContact(contact);
    for (const ContactId& id : contact.ids) {
      keys.push_back(id.value);
    }
    for (const std::string& key : keys) {
      if (key.empty()) {
        continue;
      }
      if (contact.trust == TrustLevel::Blocked) {
        sets.blocked.insert(key);
        continue;
      }
      sets.contacts.insert(key);
      if (contact.trust == TrustLevel::Friendly) {
        sets.friendly.insert(key);
      }
    }
  }
  return sets;
}

} // namespace pp::core
