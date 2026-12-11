# Third-party source dependencies

**pp-cpp-core's vendored code** (pp-browser projects/capability-repos CR012, CR027): third-party source this repo's
capabilities build is committed here, never fetched at configure time, and every copy is in the manifest
[`UPSTREAM.json`](UPSTREAM.json) — one entry per dependency with its `path`, `version`, `license`, upstream
(`repository` + `tag` + `commit`, or `source`) and how it was imported. An app that builds these capabilities takes
these copies from here; its own (pp-browser: SQLite, Opus, the QR libraries) stay in its own `third_party/`.

Built via `add_subdirectory` from [`cmake/PpCoreDependencies.cmake`](../cmake/PpCoreDependencies.cmake) (from this
repo's own folder, wherever an app fetched it), googletest from
[`cmake/PpBrowserTesting.cmake`](../cmake/PpBrowserTesting.cmake).

| Directory | Upstream | Version | License | Used by |
|-----------|----------|---------|---------|---------|
| `curl/` | [curl/curl](https://github.com/curl/curl) `curl-8_11_1` | 8.11.1 | curl | HTTP: net's backend client, the directory publish |
| `zlib/` | [qdrvm/zlib](https://github.com/qdrvm/zlib) `v1.3.0-p1` | 1.3.0-p1 | Zlib | curl, diagnostics archives |
| `googletest/` | [google/googletest](https://github.com/google/googletest) `v1.14.0` | 1.14.0 | BSD-3-Clause | Unit tests (`PP_BROWSER_BUILD_TESTS`) |
| `cpp-httplib/` | [yhirose/cpp-httplib](https://github.com/yhirose/cpp-httplib) `v0.32.0`, pp's fork ([README](cpp-httplib/README.md)) | 0.32.0 | MIT | `pp_core_http` (`pp::http`): HTTP server, client and WebSockets; alone through `cmake/PpCoreHttp.cmake` |

Imported by [`scripts/vendor/vendor_import.sh`](../scripts/vendor/vendor_import.sh) (curl) and
[`libp2p_vendor_import.sh`](../scripts/vendor/libp2p_vendor_import.sh) (zlib, googletest), which came from pp-browser
with them. The scripts refresh an entry's upstream fields in the manifest and keep the rest; bump its `version` with
the tag.

## From the pinned libraries

BoringSSL, libsodium, ML-KEM and ML-DSA come from pp-cpp-crypto; the mesh's vocabulary from pp-cpp-mesh-types
(`cmake/PpPins.cmake`). Core links no Amp and no mesh host (since v3.0.0).
