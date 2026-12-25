#pragma once

#include "mesh/types/AddressDisclosure.h"
#include "core/people/ContactTypes.h"

#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/*
 * Deprecated, with the whole header: path and relay choice leave pp-cpp-core at its next major, and pp-specs' DG010
 * (programs/dependency-graph) says where each name goes. The contacts' half stays here, as BuildContactDisclosureSets
 * (ContactPeerSets.h).
 */

/**
 * The address-disclosure policy for `audience` over the address book: each contact's device PeerIds and identity values
 * (account ids) go to `contacts`, and to `friendly` when marked Friendly — or only to `blocked` when Blocked.
 * `own_devices`: our own account's other devices, as trusted as a Friendly contact.
 */
mesh::AddressDisclosurePolicy BuildAddressDisclosurePolicy(mesh::DirectAudience audience,
                                                           const std::vector<Contact>& contacts,
                                                           const std::vector<std::string>& own_devices = {});

} // namespace pp::core
