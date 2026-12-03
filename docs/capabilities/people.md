# people — capability docs

Identity: keys, account cards, contacts, devices and the account locker's format, with the phone book's vocabulary (`people/types/`).

**Paths:** [`people/`](../../src/core/people/) (the vocabulary in [`people/types/`](../../src/core/people/types/); the peers' target `pp_core_people_peers` has its tests in [`people/peers/tests/`](../../src/core/people/peers/tests/)), included as `"core/people/…"`. Its targets are in [`CMakeLists.txt`](../../src/core/people/CMakeLists.txt); its tests carry the CTest label `capability:people`.

**Below it:** the base ([capability-repos DESIGN § Target](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DESIGN.md#target), [SRC_LAYOUT § Capabilities (across layers)](https://github.com/people-post/pp-browser/blob/main/docs/architecture/SRC_LAYOUT.md#capabilities-across-layers)).

## Docs about it

- Contracts: [ACCOUNT_CARD](https://github.com/people-post/pp-browser/blob/main/docs/contracts/ACCOUNT_CARD.md), [ACCOUNT_LOCKER](https://github.com/people-post/pp-browser/blob/main/docs/contracts/ACCOUNT_LOCKER.md), pp-specs [CARD_ENTRIES](https://github.com/people-post/pp-specs/blob/main/contracts/relay/CARD_ENTRIES.md) (`owned_relays`: `OwnedRelays.h`)
- Vectors: pp-specs `vectors/`: `account_card_vectors.json`, `account_locker_vectors.json` (at the tag `cmake/PpPins.cmake` pins; [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md))
- Projects: [multi-device-account](https://github.com/people-post/pp-browser/tree/main/projects/multi-device-account), [multi-relay](https://github.com/people-post/pp-browser/tree/main/projects/multi-relay)
- Decisions: [CR008](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr008--identity-is-people-the-backend-client-is-net-pricing-is-part-of-messaging), [CR013](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr013--lib-peers-follow-the-capability-order), [CR022](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr022--capabilities-move-into-capabilitiesname-before-any-repo-split)

These are the capability's own docs; they leave with its code when the capability leaves pp-browser ([CR025](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr025--documentation-lives-with-what-it-describes-pp-specs-public-holds-shared-contracts-vectors-and-cross-repo-programs), [CR005](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr005--move-a-capability-only-when-a-second-app-needs-it)). The contracts and projects above stay where they are until then; shared ones go to pp-specs after release 1.
