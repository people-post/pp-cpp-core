# net — capability docs

The Brief backend client: registration, the directory, blobs, push and the relay's certificate. Deployment-specific product code (CR008).

**Paths** (under this folder; includes read as before, e.g. `"lib/net/…"`): [`src/lib/net/`](../src/lib/net/), [`src/domain/registration/`](../src/domain/registration/). Its targets are in [`CMakeLists.txt`](../CMakeLists.txt); its tests carry the CTest label `capability:net`.

**Targets:** `pp_lib_net`, the clients; `pp_lib_net_certificate` ([`src/lib/net/certificate/`](../src/lib/net/certificate/)), the relay operator set and certificate (`RelayCertificate.h`) with the origin rules they use, which links no network code, checked at configure (`cmake/PpLinkClosure.cmake`), by the include gate (`check_base_includes.sh`) and by its tests linking it alone, so an offline signer can link it (pp-ledger-apps' Signer and operator app, AD005). `pp_lib_net` links it.

**Below it:** people and the base ([capability-repos DESIGN § Target](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DESIGN.md#target), [SRC_LAYOUT § Capabilities (across layers)](https://github.com/people-post/pp-browser/blob/main/docs/architecture/SRC_LAYOUT.md#capabilities-across-layers)).

## Docs about it

- Contracts: [SERVICE_ENDPOINTS](https://github.com/people-post/pp-browser/blob/main/docs/contracts/SERVICE_ENDPOINTS.md)
- Vectors: pp-specs `vectors/relay_certificate_vectors.json` (at the tag `cmake/PpPins.cmake` pins; [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md))
- Projects: [push-notifications](https://github.com/people-post/pp-browser/tree/main/projects/push-notifications), [relay-blob-upload](https://github.com/people-post/pp-browser/tree/main/projects/relay-blob-upload), [multi-relay](https://github.com/people-post/pp-browser/tree/main/projects/multi-relay), [capability-repos § A second app is waiting](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/PHASES.md#p4--the-capability-repos-when-a-second-app-needs-them-cr005--cr027)
- Decisions: [CR008](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr008--identity-is-people-the-backend-client-is-net-pricing-is-part-of-messaging), [CR022](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr022--capabilities-move-into-capabilitiesname-before-any-repo-split)

This folder holds the capability's own docs and leaves with its code when the capability leaves pp-browser ([CR025](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr025--documentation-lives-with-what-it-describes-pp-specs-public-holds-shared-contracts-vectors-and-cross-repo-programs), [CR005](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr005--move-a-capability-only-when-a-second-app-needs-it)). The contracts and projects above stay where they are until then; shared ones go to pp-specs after release 1.
