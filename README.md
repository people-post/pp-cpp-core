# pp-cpp-core

The capabilities every people-post app builds on (pp-browser projects/capability-repos
[CR027](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr027--layered-repos-each-born-on-demand-instead-of-one-capabilities-repo)):
a capability lives in the lowest repo all its users already pin, and these five are pinned by every app. The node
services left in v3.0.0 for pp-node's library, with the Amp and mesh pins (pp-dude capability-repos CR031 step 5):
core is the person's world with no mesh host and no Amp. v4.0.0 carries the host's limits in the mesh config
(`mesh.limits`, pp-cpp-mesh-types v2.0.0; pp-dude capability-repos CR031 step 9): `mesh.capacity.links` left for
`mesh.limits.max_links` ([product](docs/capabilities/product.md)).

| Capability | What | Used by |
|------------|------|---------|
| [`base`](docs/capabilities/base.md) | The shared vocabulary and mechanisms: runtime, TLS, errors, diagnostics, crypto formats, identity | everything |
| [`product`](docs/capabilities/product.md) | The headless product base the apps use: backends and what is compiled in for them, paths, profiles, the build's identity | apps only |
| [`people`](docs/capabilities/people.md) | Identity: keys, cards, contacts, devices, the locker format | pp-browser, pp-node, the operator app |
| [`payment`](docs/capabilities/payment.md) | Payment promises every paid service uses, and the unit amounts are in | pp-browser (pp-node's paid offers next) |
| [`net`](docs/capabilities/net.md) | The backend client: registration, directory, blobs, push; relay certificates and pins | pp-browser, pp-node, the operator app |

The code is `src/core/<module>/` (`"core/<module>/…"`, namespace `pp::core`). Headers sit beside their sources for
this release; public headers move to `include/core/` module by module after. A module's `internal/` headers are its
own: no other module, and no app, includes them (`check_module_deps.py` checks the modules; the path says it to the
apps). The order (what each module builds on) is [`cmake/PpCapabilitiesRoot.cmake`](cmake/PpCapabilitiesRoot.cmake) and the gates
[`scripts/check/check_capability_edges.py`](scripts/check/check_capability_edges.py) and
[`scripts/check/check_module_deps.py`](scripts/check/check_module_deps.py), which CI runs. CTest label
`capability:<name>`.

## Using it

An app pins a release tag (`pp_pin(pp-cpp-core TAG vX.Y.Z)` in its pin list), adds this repo's `cmake/` to its module
path and includes `PpCapabilitiesRoot`. It names its root `PP_APP_ROOT` (its assets, relay certificates and commit,
which `product` reads). The app's pin list owns every library's version.

A build that only needs the card (pp-specs `contracts/sharing`), such as pp-ledger's `pp-client`, includes
`cmake/PpCoreCard.cmake` instead, after its own pp-cpp-common and pp-cpp-crypto: it adds `pp_core_people_card` and the
modules it links, with no pp-cpp-mesh-types, curl or OpenSSL. `cmake/consumers/card` is such a build, run by CI.

## Building it on its own

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build -j
```

Headless, on Linux, macOS and Windows (CI builds and tests all three); `-DPP_CAPABILITIES=<names>` builds fewer. The
phones build these through an app. It pins pp-cpp-common, pp-cpp-crypto, pp-cpp-mesh-types and pp-specs
([`cmake/PpPins.cmake`](cmake/PpPins.cmake)) and vendors curl, zlib and googletest ([`third_party/`](third_party/README.md)).

## History

The code came from pp-browser with its history since it moved into `capabilities/` (capability-repos CR022), and is in `src/core/` since v1.0.0;
their earlier history, under `src/`, is in pp-browser's. The cmake helpers are `pp_core_*`.

## Releases

`main` only; a release is a tag `vX.Y.Z` on `main`.
