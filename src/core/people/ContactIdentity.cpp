#include "core/people/ContactIdentity.h"
#include "core/people/AvatarGlyph.h"
#include "core/directory/DirectoryWords.h"
#include "core/types/MultiaddrPeerId.h"

#include <algorithm>

namespace pp::core {

bool IsAccountIdentityValue(const std::string& value) {
  return value.rfind("account:", 0) == 0;
}

std::string PrimaryIdOfKind(const Contact& contact, const mesh::ContactIdKind kind) {
  for (const mesh::ContactId& id : contact.ids) {
    if (id.kind == kind && id.primary && !id.value.empty()) {
      return id.value;
    }
  }
  for (const mesh::ContactId& id : contact.ids) {
    if (id.kind == kind && !id.value.empty()) {
      return id.value;
    }
  }
  return {};
}

std::string ContactAvatarStableId(const Contact& contact) {
  return AvatarStableId(PrimaryIdOfKind(contact, mesh::ContactIdKind::Account),
                        PrimaryIdOfKind(contact, mesh::ContactIdKind::PeerId), contact.id);
}

std::optional<std::string> ContactAccountId(const Contact& contact) {
  const std::string value = PrimaryIdOfKind(contact, mesh::ContactIdKind::Account);
  if (value.empty()) {
    return std::nullopt;
  }
  return value;
}

namespace {

std::optional<std::string> PrimaryIdFromHit(const mesh::DirectoryHit& hit, const mesh::ContactIdKind kind) {
  for (const mesh::ContactId& id : hit.ids) {
    if (id.kind == kind && id.primary && !id.value.empty()) {
      return id.value;
    }
  }
  for (const mesh::ContactId& id : hit.ids) {
    if (id.kind == kind && !id.value.empty()) {
      return id.value;
    }
  }
  return std::nullopt;
}

} // namespace

std::optional<std::string> PrimaryAccountIdFromHit(const mesh::DirectoryHit& hit) {
  if (hit.account_id && !hit.account_id->empty()) {
    return *hit.account_id;
  }
  return PrimaryIdFromHit(hit, mesh::ContactIdKind::Account);
}

ContactRelayList ContactRelays(const Contact& contact, const std::optional<PeerCardRecord>& kept) {
  ContactRelayList list;
  if (kept && kept->newest_card) {
    list.from_card = true;
    list.relays = KeptRelays(*kept);
    for (const AccountCardRelay& relay : list.relays) {
      list.origins.push_back(relay.origin);
    }
    return list;
  }
  if (!contact.remote.locator_relay.empty()) {
    list.origins.push_back(contact.remote.locator_relay);
    list.relays.push_back(
        AccountCardRelay{.origin = contact.remote.locator_relay, .relay_id = contact.remote.locator_relay_id});
  }
  return list;
}

std::vector<std::string> PeerIdsFromContact(const Contact& contact) {
  std::vector<std::string> out;
  const auto add = [&](const std::string& peer_id) {
    if (peer_id.empty() || std::find(out.begin(), out.end(), peer_id) != out.end()) {
      return;
    }
    out.push_back(peer_id);
  };
  if (const DirectoryDevice* preferred = PreferredDirectoryDevice(contact.remote.endpoints)) {
    add(preferred->peer_id);
  }
  for (const DirectoryDevice& endpoint : contact.remote.endpoints) {
    add(endpoint.peer_id);
  }
  for (const ContactId& id : contact.ids) {
    if (id.kind == ContactIdKind::PeerId) {
      add(id.value);
    }
  }
  for (const std::string& ma : contact.multiaddrs) {
    add(PeerIdFromMultiaddr(ma));
  }
  return out;
}

std::string PeerIdFromContact(const Contact& contact) {
  const std::vector<std::string> ids = PeerIdsFromContact(contact);
  if (ids.empty()) {
    return {};
  }
  return ids.front();
}

bool IsContactPeerId(const std::vector<Contact>& contacts, const std::string& peer_id) {
  if (peer_id.empty()) {
    return false;
  }
  for (const Contact& contact : contacts) {
    const std::vector<std::string> ids = PeerIdsFromContact(contact);
    if (std::find(ids.begin(), ids.end(), peer_id) != ids.end()) {
      return true;
    }
  }
  return false;
}

} // namespace pp::core
