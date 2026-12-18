# base — capability docs

The mechanisms every capability uses: `types` (the shared vocabulary and ports, text by key) and `base` (the helpers, the metrics and diagnostics lines, the runtime bridge), the runtime, TLS, plain TCP sockets (`sockets`: a node's status server and the tests' loopback HTTP servers, no Asio), errors (`pp_core_error`; curl's result codes apart in `pp_core_error_curl`, so errors and crypto link no curl), diagnostics and crypto, on the libraries this repo pins only. The product's base is not here: its headless part is the `product` capability, the rest the apps' own.

**Paths:** the `src/core/` modules [`types/`](../src/core/types/), [`base/`](../src/core/base/), [`crypto/`](../src/core/crypto/), [`diagnostics/`](../src/core/diagnostics/), [`error/`](../src/core/error/), [`runtime/`](../src/core/runtime/), [`sockets/`](../src/core/sockets/), [`tls/`](../src/core/tls/), included as `"core/<module>/…"` (cpp-source-layout CS004, CS005). Its targets are in each module's `CMakeLists.txt`; its tests carry the CTest label `capability:base`.

**Below it:** the libraries this repo pins only: pp-cpp-common, pp-cpp-crypto and pp-cpp-mesh-types.

**The blob id alone:** `pp_core_blob_id` ([`crypto/blob/`](../src/core/crypto/blob/BlobId.h)), the store's blob id (pp-specs contracts/relay/STORE.md § The blob id): the id and its `blob:` text, the builder that hashes a blob fed in pieces and keeps its leaves, each chunk's audit path and its check. It links pp-cpp-common and pp-cpp-crypto only, checked at configure: a store, and a reader that checks a download, take it without the rest of core.

## Docs about it

- Architecture: [base/README](../src/core/base/README.md)
- Vectors: pp-specs `vectors/`: `alg_id_vectors.json`, `ext_area_vectors.json` (pp-cpp-crypto's and pp-cpp-common's), `kem_binding_vectors.json`, `recovery_seed_vectors.json` (what a recovery seed derives, each node's relay operator key among them; written here by `PP_WRITE_RECOVERY_SEED_VECTORS`, its committed-file check skipping until the pinned tag has it) (at the tag `cmake/PpPins.cmake` pins; [pp-specs](https://github.com/people-post/pp-specs/blob/main/vectors/README.md))

These are the capability's own docs; the contracts and vectors more than one repository implements are pp-specs'.
