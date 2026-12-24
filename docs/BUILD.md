# Building with pp-cpp-core

## On its own

```bash
cmake -S . -B build
cmake --build build -j
ctest --test-dir build -j
```

As the top-level project it builds a Release (unless told otherwise) with its tests (`PP_CORE_BUILD_TESTS`), and on
MSVC sets what an app's root sets for its whole build (below).

## In an app, or another project

Two ways in (pp-specs cpp-source-layout § 8):

- **The capabilities, from the app's root.** Pin this repository, add its `cmake/` to the module path and include
  `PpCapabilitiesRoot` after `project()` (README, "Using it"). This is how pp's apps build it.
- **Its root, from another project.** `add_subdirectory`, `FetchContent` or `pp_pin_make_available` of this
  repository: it builds the capabilities `PP_CAPABILITIES` names (default `product;payment;net`, each with what it
  needs), and none of its tests.
- **Parts alone:** `cmake/PpCoreCard.cmake` (the card), `cmake/PpCoreIdentity.cmake` (identity, on the card) and
  `cmake/PpCoreHttp.cmake` (HTTP), each with nothing else of this repository.

### What the root of the build sets

This repository sets none of these for a build it is part of; the top-level project does (this repository's own root
does them only as the top-level project):

- **The build type.** `CMAKE_BUILD_TYPE` (single-config generators): nothing here defaults it.
- **MSVC:** the runtime library (`CMAKE_MSVC_RUNTIME_LIBRARY`; this repository's own build uses the default `/MD`), the
  definitions `NOMINMAX` and `_WIN32_WINNT` (its own build: `0x0601`, Windows 7; `pp::http` needs `0x0A00` or unset),
  and `/utf-8` (sources are UTF-8; without it MSVC on a non-English Windows reads them in the local code page).
- **macOS:** `CMAKE_OSX_DEPLOYMENT_TARGET` (its own build: 14.0).

### What it needs and reads

- **CMake** 3.24 or newer. **Languages:** C and C++ (and Objective-C++ on Apple systems). **C++20.**
- **Pins** ([`cmake/PpPins.cmake`](../cmake/PpPins.cmake)): pp-cpp-common, pp-cpp-crypto, pp-cpp-mesh-types,
  pp-cpp-third-party and, with the tests, pp-specs. A build that pinned one first keeps its own tag.
- **Libraries the build may already have:** zlib (`ZLIB::ZLIB`, `zlib` or `zlibstatic`: used as is, else
  pp-cpp-third-party's) and, with the tests, googletest (`GTest::gtest`). pp-cpp-crypto's own libraries (BoringSSL,
  libsodium, ML-KEM, ML-DSA) are never replaced. curl is this repository's own (built against BoringSSL); its settings
  stay in its folder. curl links BoringSSL by its own targets (`ssl`, `crypto`); this repository defines no `OpenSSL::`
  name, so a consumer's own OpenSSL keeps `OpenSSL::SSL` / `OpenSSL::Crypto`.
- **Options:** `PP_CAPABILITIES`; `PP_HEADLESS` (default ON in its own build: nothing here draws);
  `PP_CORE_BUILD_TESTS` (default: on in a top-level build; `PP_BUILD_TESTS`, its former name, is read for one release);
  `PP_CORE_TESTING`, the testing setup a consumer's own tests can use (googletest, the pp-specs vectors, the
  `testing/` kits, `PP_BUILD_TESTS`; default: `PP_CORE_BUILD_TESTS`): with it ON and `PP_CORE_BUILD_TESTS` OFF, the
  consumer's tests build and none of this repository's are added;
  `PP_VERSION` and `PP_RELEASE_VERSION` (the app's version, which `product` names); the pins'
  `-D<PREFIX>_GIT_TAG`, `-D<PREFIX>_SOURCE_DIR` and `-DPP_SIBLINGS_DIR`.
- **Definitions it gives its users:** `PP_HEADLESS=1` in a headless build, and on Android
  `BOOST_ALL_NO_EMBEDDED_GDB_SCRIPTS` and `OUTCOME_DISABLE_INLINE_GDB_PRETTY_PRINTERS`, as public definitions of
  `pp_core_types`, which every core target links: whatever links core compiles with them. Nothing is set
  directory-wide, and no cache value of anyone else's is forced.

CI's `consumer` job configures a project that has its own googletest and zlib and adds this repository's root
([`cmake/consumers/basic`](../cmake/consumers/basic/CMakeLists.txt)), and builds part of it.
