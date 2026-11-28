# Third-party source dependencies

**pp-cpp-core's vendored code** (pp-browser projects/capability-repos CR012, CR027): third-party source this repo's
capabilities build is committed here, never fetched at configure time, and every copy is in the manifest
[`UPSTREAM.json`](UPSTREAM.json) — one entry per dependency with its `path`, `version`, `license`, upstream
(`repository` + `tag` + `commit`, or `source`) and how it was imported. An app that builds these capabilities takes
these copies from here; its own (pp-browser: SQLite, Opus, the QR libraries) stay in its own `third_party/`.

Built via `add_subdirectory` from [`cmake/dependencies.cmake`](../cmake/dependencies.cmake) and
[`cmake/libp2p_dependencies.cmake`](../cmake/libp2p_dependencies.cmake), googletest from
[`cmake/PpBrowserTesting.cmake`](../cmake/PpBrowserTesting.cmake).

| Directory | Upstream | Version | License | Used by |
|-----------|----------|---------|---------|---------|
| `curl/` | [curl/curl](https://github.com/curl/curl) `curl-8_11_1` | 8.11.1 | curl | HTTP: net's backend client, the directory publish |
| `zlib/` | [qdrvm/zlib](https://github.com/qdrvm/zlib) `v1.3.0-p1` | 1.3.0-p1 | Zlib | curl, diagnostics archives |
| `googletest/` | [google/googletest](https://github.com/google/googletest) `v1.14.0` | 1.14.0 | BSD-3-Clause | Unit tests (`PP_BROWSER_BUILD_TESTS`) |

They were imported in pp-browser (its `scripts/vendor/`), whose history holds their earlier versions; a refresh
replaces the folder with the upstream tag and updates the manifest entry.

## From the pinned libraries

BoringSSL, libsodium, ML-KEM and ML-DSA come from pp-cpp-crypto; the Amp stack and the mesh from pp-cpp-amp and
pp-cpp-mesh (`cmake/PpPins.cmake`).
