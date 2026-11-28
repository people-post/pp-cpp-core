# pp-cpp-core

The capabilities every people-post app builds on (pp-browser projects/capability-repos
[CR027](https://github.com/people-post/pp-browser/blob/main/projects/capability-repos/DECISIONS.md#cr027--layered-repos-each-born-on-demand-instead-of-one-capabilities-repo)):
a capability lives in the lowest repo all its users already pin, and these five are pinned by every app.

| Capability | What | Used by |
|------------|------|---------|
| [`base`](capabilities/base/) | The shared vocabulary and mechanisms: runtime, TLS, errors, diagnostics, crypto formats, identity | everything |
| [`product`](capabilities/product/docs/README.md) | The headless product base the apps use: backends and what is compiled in for them, paths, profiles, the build's identity | apps only |
| [`people`](capabilities/people/docs/README.md) | Identity: keys, cards, contacts, devices, the locker format | pp-browser, pp-node, the operator app |
| [`net`](capabilities/net/docs/README.md) | The backend client: registration, directory, blobs, push; relay certificates and pins | pp-browser, pp-node, the operator app |
| [`node`](capabilities/node/docs/README.md) | Node services: what a node hosts, its DHT and directory config, its own directory row | pp-browser (its mesh as a node), pp-node |

Each capability is a folder with its targets, tests (CTest label `capability:<name>`) and docs; the order (what each
builds on) is [`cmake/PpCapabilitiesRoot.cmake`](cmake/PpCapabilitiesRoot.cmake) and the gate
[`scripts/check/check_capability_edges.py`](scripts/check/check_capability_edges.py), which CI runs. Includes read as
in the app (`"lib/net/…"`, `"foundation/platform/…"`).

## Using it

An app pins a release tag (`pp_pin(pp-cpp-core TAG vX.Y.Z)` in its pin list), adds this repo's `cmake/` to its module
path and the folders it picks (`capabilities/<name>`), in the order, and names its root `PP_APP_ROOT` (its assets,
relay certificates and commit, which `product` reads). The app's pin list owns every library's version.

## Building it on its own

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build -j
```

Headless, on Linux, macOS and Windows (CI builds and tests all three); `-DPP_CAPABILITIES=<names>` builds fewer. The phones build these through an app.
It pins pp-cpp-common, pp-cpp-crypto, pp-cpp-amp, pp-cpp-mesh and pp-specs ([`cmake/PpPins.cmake`](cmake/PpPins.cmake))
and vendors curl, zlib and googletest ([`third_party/`](third_party/README.md)).

## History

The folders came from pp-browser with their history since they moved into `capabilities/` (capability-repos CR022);
their earlier history, under `src/`, is in pp-browser's. The cmake helpers keep their `pp_browser_*` names for now.

## Releases

`main` only; a release is a tag `vX.Y.Z` on `main`.
