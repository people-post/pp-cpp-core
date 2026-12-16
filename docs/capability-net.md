# net — capability docs

The org backend's client: registration, the directory, blobs, push and the relay's certificate, with the records a provider signs that a relay's certificate proves (ownership, the provider receipt, a node relay's invites and offers). Deployment-specific product code.

**Paths:** [`net/`](../src/core/net/), included as `"core/net/…"`. Its targets are in [`CMakeLists.txt`](../src/core/net/CMakeLists.txt); its tests carry the CTest label `capability:net`.

**Targets:** `pp_core_net`, the clients; `pp_core_net_cert` ([`net/certificate/`](../src/core/net/certificate/)), the relay operator set and certificate (`RelayCertificate.h`) with the origin rules they use; who owns a relay, both ways (`RelayOwnership.h`: the certificate's `owner` entry and the card's `owned_relays`, people's `OwnedRelays.h`); the provider receipt and its revoke (`ProviderReceipt.h`: the codec, the verifier a provider's services run in-process, the registrar's issuing); a node relay's invite and offer (`NodeRelayRecords.h`). In `pp_core_net`, a node relay's link (`RelayLink.h`: `pp-relay-v1:`, with its relays, and a text and a QR form), a new node's claim code (`NodeClaimCode.h`: `pp-node-claim-v1:`, read and written as a link is) and the claim's client (`NodeClaimClient.h`: the request card, the signed `claim` and its refusals, the lost answer). It links no network code, checked at configure (`cmake/PpLinkClosure.cmake`), and by its tests linking it alone, so an offline signer can link it. `pp_core_net` links it. `pp_core_net_registration` holds the registration workflows, the client side of the provider receipt among them (`ProviderReceipts.h`: the newest receipt per provider kept from register/finish, renewed at its registrar with two days left, dropped when it ends or its provider revokes the account; the profile's `provider_receipts.json`).

**Below it:** people and the base.

## Docs about it

- Contracts: pp-specs [PROVIDER_RECEIPT](https://github.com/people-post/pp-specs/blob/main/contracts/relay/PROVIDER_RECEIPT.md), [NODE_RELAY_RECORDS](https://github.com/people-post/pp-specs/blob/main/contracts/relay/NODE_RELAY_RECORDS.md), [CARD_ENTRIES](https://github.com/people-post/pp-specs/blob/main/contracts/relay/CARD_ENTRIES.md), [LINK](https://github.com/people-post/pp-specs/blob/main/contracts/relay/LINK.md), [CLAIM](https://github.com/people-post/pp-specs/blob/main/contracts/relay/CLAIM.md)
- Vectors: pp-specs `vectors/relay_certificate_vectors.json`, `relay_certificate_v2_vectors.json`, `provider_receipt_vectors.json` and `relay_link_vectors.json` (the link, the claim code, the claim's signed bytes) (at the tag `cmake/PpPins.cmake` pins; [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md)), each written here by its `PP_WRITE_<NAME>_VECTORS`; the provider receipt's and the link's committed-file checks skip until the pinned tag has the file
- Decisions: pp-specs node-services [NS016](https://github.com/people-post/pp-specs/blob/main/programs/node-services/DECISIONS.md#ns016--the-provider-receipt-one-registration-every-service-of-the-provider-accepts)

These are the capability's own docs; the contracts and vectors more than one repository implements are pp-specs'.
