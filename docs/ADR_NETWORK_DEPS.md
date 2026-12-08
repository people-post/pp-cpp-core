# ADR: Core does not depend on the mesh host or on Amp

**Status:** Proposed — design only; this change adds no code  
**Date:** 2026-12-08  
**Builds on:** the card-only build ([cmake/PpCoreCard.cmake](../cmake/PpCoreCard.cmake), pp-specs cards SC010). The mesh side is [pp-cpp-mesh ADR_HOST_API](https://github.com/people-post/pp-cpp-mesh/blob/docs/host-api/docs/ADR_HOST_API.md) ([#30](https://github.com/people-post/pp-cpp-mesh/pull/30)); the Amp side is [pp-cpp-amp ADR_HOST_API](https://github.com/people-post/pp-cpp-amp/blob/docs/host-api/docs/ADR_HOST_API.md) ([#63](https://github.com/people-post/pp-cpp-amp/pull/63)).

## Context

pp-cpp-core is the capabilities every app builds on: base, product, people, net, and node. Its own CI pins pp-cpp-common, pp-cpp-crypto, pp-cpp-amp, and pp-cpp-mesh ([cmake/PpPins.cmake](../cmake/PpPins.cmake)). [cmake/PpCapabilitiesRoot.cmake](../cmake/PpCapabilitiesRoot.cmake) fetches Amp and then the mesh on every configure, including a configure that never builds `node`.

Two different mesh things are in that pin.

`pp_mesh_types` is vocabulary: directory rows, hop candidates, relay scope, address disclosure, `IDirectoryClient`, `MeshExecutors`, `PublicAddress`. It links pp-cpp-common only. Core uses it from `types` (`MeshConfig`, `DialWorthyMultiaddrs`), `runtime` (`AppRuntimeMeshExecutors`), `product` (`MeshRole`), `people` (contacts, the hop policy, the directory), and `net` (the directory client, `PublicAddress`). The card build already leaves it out (`PP_CORE_CARD_ALONE`).

`pp_mesh` is the networking realization: `MeshHost`, reach, the DHT, the directory server, punch, dial-back, and the circuit and media relays. It publicly links `pp_amp_link`. Fetching the mesh repo fetches Amp, because [pp-cpp-mesh cmake/PpMeshDeps.cmake](https://github.com/people-post/pp-cpp-mesh/blob/main/cmake/PpMeshDeps.cmake) declares pp-cpp-amp before it builds. Two core targets publicly link `pp_mesh`:

- `pp_core_node` (`NodeMeshServices`). This is the one that drives a host: it registers seed endpoints, configures the DHT and the directory, builds the local directory row, and sets relay admission. pp-dude `ProductMesh` and pp-node `NodeBootstrap` call it. The file includes `amp/L1/Types.h` for one symbol, `pp::adp::kWireVersion`, and it calls `MeshHost::Amp()` for the local peer id, `Links().RegisterEndpoint`, `Links().SetAdvertisedNodeInfo`, and the circuit and media-relay servers' admission.
- `pp_core_people_peers` (built when `PP_HEADLESS` is off). `DirectoryShadowCache` and `AccountKeyResolver` use `mesh::IDirectoryClient` and `mesh::DirectoryHit` only. Those types are in `pp_mesh_types`. The link to `pp_mesh` pulls the host and Amp into every app that links the peers library.

So a phone that shows contacts, and a ledger client that only needs a card, are not the reason Amp is fetched. `node` is, and the peers library is linked wider than it reads. The default capability set is `product;node` ([CMakeLists.txt](../CMakeLists.txt)), so this repo's own build always compiles both realizations.

## Decision (proposed)

Core depends on `pp_mesh_types`. It does not depend on `pp_mesh` or on pp-cpp-amp.

The vocabulary stays. Contacts, the directory, hop policy, and mesh config keep one definition with the mesh, and that definition links no socket.

The realization stays with the programs that run a mesh. pp-dude and pp-node already pin pp-cpp-mesh and pp-cpp-amp. They are the callers of `NodeMeshServices`. Core does not fetch Amp, and it does not build `pp_mesh`, unless a consumer asks for the node capability after it has already provided the mesh.

### Suggested changes

1. **Relink the peers library.** `pp_core_people_peers` links `pp_mesh_types` instead of `pp_mesh`. No call in that library changes. An app that links it stops linking the host and Amp through core.
2. **A types-only mesh build.** pp-cpp-mesh gains a switch (proposed name `PP_MESH_TYPES_ONLY`) that builds `pp_mesh_types` and does not fetch Amp and does not define `pp_mesh`. Core cannot drop Amp while fetching today's mesh repo, because the mesh's own cmake fetches Amp before it builds the types.
3. **Core's pin and root.** Drop the pp-cpp-amp pin and `include(PpCppAmp)`. Fetch pp-cpp-mesh with the types-only switch for the default capabilities. `PP_CAPABILITIES_DEFAULT` becomes `product`. A configure of this repo then builds base, product, people, and net, and links no Amp target and no `pp_mesh`.
4. **Node is a consumer, like the card.** `src/core/node` stays in this repo so pp-dude and pp-node keep one copy. It is not in the default build. A `cmake/PpCoreNode.cmake`, included by those two apps after they have added `pp_mesh`, builds `pp_core_node`. `cmake/consumers/node` is that build in CI, the way `cmake/consumers/card` is the card build: it is allowed to fetch the mesh, and the mesh fetches Amp. The default job fetches neither realization.
5. **Node stops naming Amp.** Once the mesh host exposes register-endpoint, local peer id, advertised node info, relay admission, and the wire version (the return values in the mesh host-API proposal), `NodeMeshServices` calls those and drops `#include "amp/L1/Types.h"`. Until then the node consumer still compiles against Amp, through `MeshHost`, inside the job from step 4. The default core build does not.

### What stays

`pp_mesh_types` and the core types that wrap it (`MeshConfig`, `DialWorthyMultiaddrs`, `MeshRole`, the people hop policy, `IDirectoryClient` in net and people). The card build stays free of mesh types as well. Curl and OpenSSL stay on `net`; this ADR does not move HTTP.

## Callers

| Caller | Today | After |
|--------|-------|-------|
| This repo's default CI | Pins Amp and the mesh; default capabilities include `node` | Types-only mesh; default capabilities are `product`; no Amp pin |
| `pp_core_people_peers` | Publicly links `pp_mesh` | Links `pp_mesh_types` |
| pp-dude `ProductMesh`, pp-node `NodeBootstrap` | Link `pp_core_node`, which links `pp_mesh` | Include `PpCoreNode` after their own mesh. They already pin Amp and the mesh |
| pp-ledger `pp-client` | `PpCoreCard`, no Amp, no mesh | Unchanged |

## Consequences

- Accepting this records it as a decision. Until then nothing here is scheduled, and the pins stay.
- Steps 1 and 3 are source-compatible for every target except `pp_core_node`, which leaves the default build at step 3 and comes back through `PpCoreNode` at step 4. pp-dude and pp-node update in that step: one include, no change to `NodeMeshServices`'s behavior.
- Step 2 is a pp-cpp-mesh change and lands first. Step 5 waits on the mesh host methods; it does not gate steps 1–4.
- A core change that needs the mesh host belongs in `src/core/node` and is built by the node consumer, not by adding `pp_mesh` to `people`, `net`, or `types`.

## Alternatives

- **Keep both pins and treat `pp_mesh_types` as the discipline.** This is the tree today. `people_peers` links the host, and every configure fetches Amp, so the discipline is a comment.
- **Move `NodeMeshServices` into pp-node and have pp-dude depend on that library.** One copy is the point of the file living here: both apps call it. A second library that both pin is `PpCoreNode` without a new repo.
- **Copy the mesh vocabulary into core and drop pp-cpp-mesh entirely.** Contacts, directory hits, and hop candidates would then have two definitions. The types target exists so they have one, and so a layer can use them without Amp.
