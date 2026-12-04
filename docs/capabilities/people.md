# people — capability docs

Identity: keys, account cards, contacts, devices and the account locker's format, with the phone book's vocabulary (`people/types/`).

**Paths:** [`people/`](../../src/core/people/) (the vocabulary in [`people/types/`](../../src/core/people/types/); the peers' target `pp_core_people_peers` has its tests in [`people/peers/tests/`](../../src/core/people/peers/tests/)), included as `"core/people/…"`. Its targets are in [`CMakeLists.txt`](../../src/core/people/CMakeLists.txt); its tests carry the CTest label `capability:people`.

**Targets:** `pp_core_people`; `pp_core_people_card` ([`people/card/`](../../src/core/people/card/)), the card (`Card.h`: `.ppcard` and `pp-card-v1:`, the signing bytes of `ledger-key` and `relay-host`, the fingerprint, the earlier formats read as cards) and the shared files (`SharedFile.h`: the envelope, never a secret, the `.ppcert` file). It links pp-cpp-common, pp-cpp-crypto and the base's crypto only, and no network code, checked at configure and by its tests linking it alone, so pp-ledger's `pp-client` and pp-node link it alone (pp-specs cards SC010). `pp_core_people` links it; checking a `messaging` entry's account card is people's (`CardMessaging.h`).

**Below it:** the base ([capability-repos DESIGN § Target](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DESIGN.md#target), [SRC_LAYOUT § Capabilities (across layers)](https://github.com/people-post/pp-browser/blob/main/docs/architecture/SRC_LAYOUT.md#capabilities-across-layers)).

## Docs about it

- Contracts: pp-specs [sharing](https://github.com/people-post/pp-specs/blob/main/contracts/sharing/README.md) (the card, the shared files), [ACCOUNT_CARD](https://github.com/people-post/pp-browser/blob/main/docs/contracts/ACCOUNT_CARD.md), [ACCOUNT_LOCKER](https://github.com/people-post/pp-browser/blob/main/docs/contracts/ACCOUNT_LOCKER.md), pp-specs [CARD_ENTRIES](https://github.com/people-post/pp-specs/blob/main/contracts/relay/CARD_ENTRIES.md) (`owned_relays`: `OwnedRelays.h`)
- Vectors: pp-specs `vectors/`: `account_card_vectors.json`, `account_locker_vectors.json`, `card_vectors.json` (at the tag `cmake/PpPins.cmake` pins; [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md))
- Projects: [multi-device-account](https://github.com/people-post/pp-browser/tree/main/projects/multi-device-account), [multi-relay](https://github.com/people-post/pp-browser/tree/main/projects/multi-relay)
- Decisions: [CR008](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr008--identity-is-people-the-backend-client-is-net-pricing-is-part-of-messaging), [CR013](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr013--lib-peers-follow-the-capability-order), [CR022](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr022--capabilities-move-into-capabilitiesname-before-any-repo-split)

These are the capability's own docs; they leave with its code when the capability leaves pp-browser ([CR025](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr025--documentation-lives-with-what-it-describes-pp-specs-public-holds-shared-contracts-vectors-and-cross-repo-programs), [CR005](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr005--move-a-capability-only-when-a-second-app-needs-it)). The contracts and projects above stay where they are until then; shared ones go to pp-specs after release 1.
