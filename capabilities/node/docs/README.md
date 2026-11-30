# node — capability docs

Node services: what a node hosts, its DHT and directory config, its own directory row. The ledger role is its own capability, [`capabilities/ledger/`](https://github.com/people-post/pp-node/blob/main/capabilities/ledger/docs/README.md). Headless; pp-node and the product's mesh share it. pp-node itself is an app (`apps/node/`).

**Paths** (under this folder; includes read as before, e.g. `"domain/node/…"`): [`src/domain/node/`](../src/domain/node/). Its targets are in [`CMakeLists.txt`](../CMakeLists.txt); its tests carry the CTest label `capability:node`.

**Below it:** people, net and the base ([capability-repos DESIGN § Target](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DESIGN.md#target), [SRC_LAYOUT § Capabilities (across layers)](https://github.com/people-post/pp-browser/blob/main/docs/architecture/SRC_LAYOUT.md#capabilities-across-layers)).

## Docs about it

- Architecture: [BUILD § Headless mesh node (`pp-node`)](https://github.com/people-post/pp-browser/blob/main/docs/ops/BUILD.md#headless-mesh-node-pp-node)
- Contracts: [NODE_METRICS](https://github.com/people-post/pp-browser/blob/main/docs/contracts/NODE_METRICS.md); the directory a node serves on the mesh: pp-cpp-mesh [MESH_DIRECTORY_AMP](https://github.com/people-post/pp-cpp-mesh/blob/main/docs/contracts/MESH_DIRECTORY_AMP.md)
- Projects: [p2p-mesh](https://github.com/people-post/pp-browser/tree/main/projects/p2p-mesh), [hard-lab](https://github.com/people-post/pp-browser/tree/main/projects/hard-lab)
- Decisions: [CR017](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr017--pp-node-is-an-app-the-node-capability-is-domainnode), [CR022](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr022--capabilities-move-into-capabilitiesname-before-any-repo-split)

This folder holds the capability's own docs and leaves with its code when the capability leaves pp-browser ([CR025](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr025--documentation-lives-with-what-it-describes-pp-specs-public-holds-shared-contracts-vectors-and-cross-repo-programs), [CR005](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr005--move-a-capability-only-when-a-second-app-needs-it)). The contracts and projects above stay where they are until then; shared ones go to pp-specs after release 1.
