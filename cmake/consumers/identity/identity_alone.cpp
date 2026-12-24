// Identity alone: its stores and checks, linked on identity's floor (cmake/PpCoreIdentity.cmake).
#include "core/people/AccountCard.h"
#include "core/people/DevicePeerId.h"
#include "core/people/IdentityStore.h"
#include "core/people/PeerCards.h"
#include "core/people/PeerKemKeyStore.h"
#include "core/people/PeerSigningKeyStore.h"

#include <cstdio>

int main() {
  pp::core::PeerSigningKeyStore signing;
  pp::core::PeerKemKeyStore kem;
  // A key that is not one is refused under either kind; an empty device key has no PeerId.
  const bool refused = !signing.Put("account", "account:x", {"not a key", "test", std::nullopt}) &&
                       !signing.Put("peer_id", "12D3KooWX", {"not a key", "test", std::nullopt}) &&
                       !kem.Put("account", "account:x", {}) && !pp::core::DevicePeerIdFromKey("");
  if (!refused) {
    std::fprintf(stderr, "identity alone: a bad key was kept\n");
    return 1;
  }
  return 0;
}
