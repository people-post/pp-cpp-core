# ADR: Core does not depend on the mesh host or on Amp

**Status:** Proposed — design only; this change adds no code  
**Date:** 2026-12-08  
**Builds on:** the card-only build ([cmake/PpCoreCard.cmake](../cmake/PpCoreCard.cmake), pp-specs cards SC010). The mesh side is [pp-cpp-mesh ADR_HOST_API](https://github.com/people-post/pp-cpp-mesh/blob/docs/host-api/docs/ADR_HOST_API.md) ([#30](https://github.com/people-post/pp-cpp-mesh/pull/30)); the Amp side is [pp-cpp-amp ADR_HOST_API](https://github.com/people-post/pp-cpp-amp/blob/docs/host-api/docs/ADR_HOST_API.md) ([#63](https://github.com/people-post/pp-cpp-amp/pull/63)).

## Context

pp-cpp-core is the capabilities every app builds on: base, product, people, net, and node. Its own CI pins pp-cpp-common, pp-cpp-crypto, pp-cpp-amp, and pp-cpp-mesh ([cmake/PpPins.cmake](../cmake/PpPins.cmake)). [cmake/PpCapabilitiesRoot.cmake](../cmake/PpCapabilitiesRoot.cmake) fetches Amp and then the mesh on every configure, including a configure that never builds `node`.

Two different mesh things are in that pin.

`pp_mesh_types` links pp-cpp-common only, and it mixes two vocabularies. The shared records are the phone book (`DirectoryHit`, `MeshNodeHit`, `IDirectoryClient`), address disclosure, the hop candidate, relay scope, and the capability flags. Core's people, net, and config speak these, and the mesh engines construct the same rows. The mesh protocol words are service load, media channels, multiaddr ranking (`MeshHopDial`), the DHT, capacity, and media-relay config, and `MeshExecutors`. `PublicAddress` is the public-IPv4 / IPv6 check the public-only socket uses. Core uses the target from `types` (`MeshConfig`, `DialWorthyMultiaddrs`), `runtime` (`AppRuntimeMeshExecutors`), `product` (`MeshRole`), `people` (contacts, the hop policy, the directory), and `net` (the directory client, `PublicAddress`). The card build already leaves it out (`PP_CORE_CARD_ALONE`).

`pp_mesh` is the networking realization: `MeshHost`, reach, the DHT, the directory server, punch, dial-back, and the circuit and media relays. It publicly links `pp_amp_link`. Fetching the mesh repo fetches Amp, because [pp-cpp-mesh cmake/PpMeshDeps.cmake](https://github.com/people-post/pp-cpp-mesh/blob/main/cmake/PpMeshDeps.cmake) declares pp-cpp-amp before it builds. Two core targets publicly link `pp_mesh`:

- `pp_core_node` (`NodeMeshServices`). This is the one that drives a host: it registers seed endpoints, configures the DHT and the directory, builds the local directory row, and sets relay admission. pp-dude `ProductMesh` and pp-node `NodeBootstrap` call it. The file includes `amp/L1/Types.h` for one symbol, `pp::adp::kWireVersion`, and it calls `MeshHost::Amp()` for the local peer id, `Links().RegisterEndpoint`, `Links().SetAdvertisedNodeInfo`, and the circuit and media-relay servers' admission.
- `pp_core_people_peers` (built when `PP_HEADLESS` is off). `DirectoryShadowCache` and `AccountKeyResolver` use `mesh::IDirectoryClient` and `mesh::DirectoryHit` only. Those types are in `pp_mesh_types`. The link to `pp_mesh` pulls the host and Amp into every app that links the peers library.

So a phone that shows contacts, and a ledger client that only needs a card, are not the reason Amp is fetched. `node` is, and the peers library is linked wider than it reads. The default capability set is `product;node` ([CMakeLists.txt](../CMakeLists.txt)), so this repo's own build always compiles both realizations.

## Decision (proposed)

Core does not depend on `pp_mesh` or on pp-cpp-amp.

The shared records keep one definition, and that definition links no socket and no Amp. The mesh protocol words stay in pp-cpp-mesh. `PublicAddress` moves into `pp_common`. The card stays free of the shared records. Where those records are defined is open; either option below satisfies this. Headers stay `mesh/types/…` and names stay `pp::mesh::`, so call sites do not change.

The realization stays with the programs that run a mesh. pp-dude and pp-node already pin pp-cpp-mesh and pp-cpp-amp. They are the callers of `NodeMeshServices`. Core does not fetch Amp, and it does not build `pp_mesh`, unless a consumer asks for the node capability after it has already provided the mesh.

### Option A — a new repo

A small library that depends only on pp-cpp-common. The mesh and core both depend downward on it. Mesh stops publishing the shared-record headers. `PublicAddress` moves into `pp_common`. Core's default build fetches that repo and does not fetch pp-cpp-mesh at all.

The cost is a pin. Dude, node, and core each add it to the version set they own. A directory-field change and a mesh-behavior change that ship together become two tags.

### Option B — a second target in pp-cpp-common

`pp_common` stays the foundation and gains `PublicAddress`. A second target in the same repo holds the shared records and depends only on `pp_common`. Both ship on common's existing tag, so mesh, core, and the apps gain no new pin. The mesh links the records target. Core's default build already fetches common and does not fetch pp-cpp-mesh. The card links `pp_common` only.

The cost is the common tag. A directory-field change bumps pp-cpp-common, and the changelog of that repo carries both foundation fixes and phone-book fields.

### Suggested changes

1. **Relink the peers library.** `pp_core_people_peers` links the shared records (the new repo, or common's records target) instead of `pp_mesh`. No call in that library changes. An app that links it stops linking the host and Amp through core.
2. **Give the records a home.** Option A adds the repo and moves the shared-record headers into it. Option B adds the records target to pp-cpp-common and moves those headers there. `PublicAddress` moves into `pp_common` either way. Until that home exists, pp-cpp-mesh can grow a switch (proposed name `PP_MESH_TYPES_ONLY`) that builds `pp_mesh_types` and does not fetch Amp and does not define `pp_mesh`. Core cannot drop Amp while fetching today's mesh repo, because the mesh's own cmake fetches Amp before it builds the types.
3. **Core's pin and root.** Drop the pp-cpp-amp pin and `include(PpCppAmp)`. The default capabilities fetch the records' home and do not fetch pp-cpp-mesh. `PP_CAPABILITIES_DEFAULT` becomes `product`. A configure of this repo then builds base, product, people, and net, and links no Amp target and no `pp_mesh`.
4. **Node is a consumer, like the card.** `src/core/node` stays in this repo so pp-dude and pp-node keep one copy. It is not in the default build. A `cmake/PpCoreNode.cmake`, included by those two apps after they have added `pp_mesh`, builds `pp_core_node`. `cmake/consumers/node` is that build in CI, the way `cmake/consumers/card` is the card build: it is allowed to fetch the mesh, and the mesh fetches Amp. The default job fetches neither realization.
5. **Node stops naming Amp.** Once the mesh host exposes register-endpoint, local peer id, advertised node info, relay admission, and the wire version (the return values in the mesh host-API proposal), `NodeMeshServices` calls those and drops `#include "amp/L1/Types.h"`. Until then the node consumer still compiles against Amp, through `MeshHost`, inside the job from step 4. The default core build does not.

### What stays

The core types that wrap the records (`MeshConfig`, `DialWorthyMultiaddrs`, `MeshRole`, the people hop policy, `IDirectoryClient` in net and people). The mesh protocol words stay in pp-cpp-mesh. The card build stays free of the shared records. Curl and OpenSSL stay on `net`; this ADR does not move HTTP.

## Callers

| Caller | Today | After |
|--------|-------|-------|
| This repo's default CI | Pins Amp and the mesh; default capabilities include `node` | Fetches the records' home (new repo, or common's second target); default capabilities are `product`; no Amp pin and no mesh pin |
| `pp_core_people_peers` | Publicly links `pp_mesh` | Links the shared records |
| pp-dude `ProductMesh`, pp-node `NodeBootstrap` | Link `pp_core_node`, which links `pp_mesh` | Include `PpCoreNode` after their own mesh. They already pin Amp and the mesh. Option A adds one pin |
| pp-ledger `pp-client` | `PpCoreCard`, no Amp, no mesh | Unchanged. It links `pp_common` and not the records |

## Consequences

- Accepting this records the drop of the mesh host and Amp. The home of the shared records is chosen with it, option A or option B. Until then nothing here is scheduled, and the pins stay.
- Steps 1 and 3 are source-compatible for every target except `pp_core_node`, which leaves the default build at step 3 and comes back through `PpCoreNode` at step 4. pp-dude and pp-node update in that step: one include, no change to `NodeMeshServices`'s behavior. Option A also adds a pin to those apps.
- The records' home (step 2) lands before core drops the mesh pin. The types-only mesh switch is the bridge when that home is not ready yet. Step 5 waits on the mesh host methods; it does not gate steps 1–4.
- A core change that needs the mesh host belongs in `src/core/node` and is built by the node consumer, not by adding `pp_mesh` to `people`, `net`, or `types`.

## Alternatives

- **Keep both pins and treat `pp_mesh_types` as the discipline.** This is the tree today. `people_peers` links the host, and every configure fetches Amp, so the discipline is a comment.
- **Move `NodeMeshServices` into pp-node and have pp-dude depend on that library.** One copy is the point of the file living here: both apps call it. A second library that both pin is `PpCoreNode` without a new repo.
- **Copy the mesh vocabulary into core and drop pp-cpp-mesh entirely.** Contacts, directory hits, and hop candidates would then have two definitions. The records exist so they have one, and so a layer can use them without Amp. Putting them in core makes the mesh depend on core while core's node still depends on the mesh.
- **Leave the records in pp-cpp-mesh behind the types-only switch, and stop there.** Core drops Amp. It still pins the mesh repo to get a contact. Option A and option B are the two ways to stop doing that.
