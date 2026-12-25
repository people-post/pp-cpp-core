#include "core/people/ContactAddressDisclosure.h"

#include "core/people/ContactPeerSets.h"

#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

mesh::AddressDisclosurePolicy BuildAddressDisclosurePolicy(const mesh::DirectAudience audience,
                                                           const std::vector<Contact>& contacts,
                                                           const std::vector<std::string>& own_devices) {
  ContactDisclosureSets sets = BuildContactDisclosureSets(contacts, own_devices);
  mesh::AddressDisclosurePolicy policy;
  policy.audience = audience;
  policy.contacts = std::move(sets.contacts);
  policy.friendly = std::move(sets.friendly);
  policy.blocked = std::move(sets.blocked);
  return policy;
}

} // namespace pp::core
