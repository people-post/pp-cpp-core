#include "core/people/PeerDisplayLabel.h"

namespace pp::core {

std::string FormatContactTitle(const Contact& contact) {
  const std::string title = ContactEffectiveTitle(contact);
  if (!title.empty()) {
    return title;
  }
  if (!contact.display_name.empty()) {
    return contact.display_name;
  }
  return contact.server_nickname;
}

std::string DirectoryHitName(const DirectoryHit& hit) {
  return !hit.nickname.empty() ? hit.nickname : hit.display_name;
}

std::string FormatDirectoryTitle(const DirectoryHit& hit) {
  const std::string nick = DirectoryHitName(hit);
  std::string person_id;
  if (hit.account_id && !hit.account_id->empty()) {
    person_id = *hit.account_id;
  }
  if (person_id.empty()) {
    for (const ContactId& id : hit.ids) {
      if (id.kind == ContactIdKind::Account && !id.value.empty()) {
        person_id = id.value;
        break;
      }
    }
  }
  if (person_id.empty()) {
    person_id = hit.hit_id;
  }

  std::string title;
  if (!nick.empty()) {
    title = "~" + nick;
  }
  const std::string short_id = ShortPersonId(person_id);
  if (!short_id.empty()) {
    if (!title.empty()) {
      title += " ";
    }
    title += "@" + short_id;
  }
  return title;
}

} // namespace pp::core
