# people — capability docs

Identity: keys, account cards, contacts, devices and the account locker's format, with the phone book's vocabulary (`people/types/`).

**Paths:** [`people/`](../src/core/people/) (the vocabulary in [`people/types/`](../src/core/people/types/); the peers' target `pp_core_people_peers` has its tests in [`people/peers/tests/`](../src/core/people/peers/tests/)), included as `"core/people/…"`. Its targets are in [`CMakeLists.txt`](../src/core/people/CMakeLists.txt); its tests carry the CTest label `capability:people`.

**Targets:** `pp_core_people`; `pp_core_people_card` ([`people/card/`](../src/core/people/card/)), the card (`Card.h`: `.ppcard` and `pp-card-v1:`; `CardView.h`: what a screen shows of a card read, every entry with how far it checked out, the signing bytes of `ledger-key` and `relay-host`, the fingerprint, the earlier formats read as cards) and the shared files (`SharedFile.h`: the envelope, never a secret, the `.ppcert` file). It links pp-cpp-common, pp-cpp-crypto and the base's crypto only, and no network code, checked at configure and by its tests linking it alone, so the ledger's client and a node link it alone (pp-specs cards SC010). A build without pp-cpp-core's other dependencies (pp-cpp-mesh-types, curl, OpenSSL) adds it through `cmake/PpCoreCard.cmake`: the mesh's types in `types` and `pp_core_error_curl` are left out there (`PP_CORE_CARD_ALONE`), and CI builds `cmake/consumers/card` that way. `pp_core_people` links it; checking a `messaging` entry's account card is people's (`CardMessaging.h`): an app that shows contacts reads a card file with `ReadCardFileChecked`, and the card target alone skips such an entry, kept, as one it cannot check.

**Below it:** the base.

## Docs about it

- Contracts: pp-specs [sharing](https://github.com/people-post/pp-specs/blob/main/contracts/sharing/README.md) (the card, the shared files), pp-specs [CARD_ENTRIES](https://github.com/people-post/pp-specs/blob/main/contracts/relay/CARD_ENTRIES.md) (`owned_relays`: `OwnedRelays.h`; `device_features`: `DeviceFeatures.h`, written by `OwnCards::SetDeviceFeatures`)
- Vectors: pp-specs `vectors/`: `account_card_vectors.json`, `account_locker_vectors.json`, `card_vectors.json` (at the tag `cmake/PpPins.cmake` pins; [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md))

These are the capability's own docs; the contracts and vectors more than one repository implements are pp-specs'.
