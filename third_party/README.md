# Third-party source dependencies

**pp-cpp-core's vendored code** (pp-browser projects/capability-repos CR012, CR027): third-party source this repo's
capabilities build is committed here, never fetched at configure time, and every copy is in the manifest
[`UPSTREAM.json`](UPSTREAM.json) — one entry per dependency with its `path`, `version`, `license`, upstream
(`repository` + `tag` + `commit`, or `source`) and how it was imported. An app that builds these capabilities takes
these copies from here; its own (pp-browser: SQLite, Opus, the QR libraries) stay in its own `third_party/`.

Built via `add_subdirectory` from [`cmake/PpCoreDependencies.cmake`](../cmake/PpCoreDependencies.cmake) (from this
repo's own folder, wherever an app fetched it). zlib and googletest are pp-cpp-third-party's, pinned in
[`cmake/PpPins.cmake`](../cmake/PpPins.cmake) (pp-specs cpp-source-layout CS020).

| Directory | Upstream | Version | License | Used by |
|-----------|----------|---------|---------|---------|
| `curl/` | [curl/curl](https://github.com/curl/curl) `curl-8_11_1` | 8.11.1 | curl | HTTP: net's backend client, the directory publish |
| `cpp-httplib/` | [yhirose/cpp-httplib](https://github.com/yhirose/cpp-httplib) `v0.32.0`, pp's fork ([README](cpp-httplib/README.md)) | 0.32.0 | MIT | `pp_core_http` (`pp::http`): HTTP server, client and WebSockets; alone through `cmake/PpCoreHttp.cmake` |

curl is imported by [`scripts/vendor/vendor_import.sh`](../scripts/vendor/vendor_import.sh), which refreshes its
upstream fields in the manifest and keeps the rest; bump its `version` with the tag.

[`THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md) at the root gathers each copy's licence and what pp changed, for
a product to ship (pp-specs cpp-source-layout CS023). The manifest's `spdx`, `shipped` and `licence_files` fields feed
it, and `scripts/check/check_third_party_notices.py` (pp-cpp-common's canonical check) fails when the two disagree: a
new version or copy updates both in the same pull request.

Local curl CMake patches, both listed in [`UPSTREAM.json`](UPSTREAM.json); keep them when curl is re-imported:

- curl links `${OPENSSL_LIBRARIES}` (pp-cpp-crypto's BoringSSL targets) instead of the `OpenSSL::` names.
- The CA `none` / `auto` sentinels clear the normal variables as well as the cache entries before `curl_config.h` is
  generated. Core passes its settings as normal variables (CMP0126 NEW); clearing only the cache embedded a literal
  `none` certificate path, which broke HTTPS on iOS before its system-trust callback ran. `PpCoreDependencies.cmake`
  rejects a `none` / `auto` CA path in the generated header at configure time. Certificate and hostname verification
  are unchanged.

## From the pinned libraries

BoringSSL, libsodium, ML-KEM and ML-DSA come from pp-cpp-crypto; the mesh's vocabulary from pp-cpp-mesh-types
(`cmake/PpPins.cmake`). Core links no Amp and no mesh host (since v3.0.0).
