# Agent guide for pp-cpp-core

Read the [common agent guide](https://github.com/people-post/pp-specs/blob/main/agents/COMMON.md) first. This file adds
what is specific to this repository.

## What this repository is

The capabilities every pp app builds on, in `src/core/<module>/` (`pp::core`): `base` (runtime, TLS, errors,
diagnostics, crypto formats), `product` (the headless product base: backends, paths, profiles, the build's identity),
`people` (keys, cards, contacts, devices), `payment` (payment promises) and `net` (the backend client and relay
certificates). It also builds HTTP alone (`pp::http`, its cpp-httplib fork) and the card alone. It has no mesh host and
no Amp, and names no app: an app sets its product identity at startup.

## What it builds on

pp-cpp-common, pp-cpp-crypto (BoringSSL for TLS), pp-cpp-mesh-types (the mesh config's vocabulary), pp-cpp-third-party
(zlib, googletest) and pp-specs (test vectors), pinned in `cmake/PpPins.cmake`; `cmake/PpFetchPin.cmake` is
pp-cpp-common's copy. curl and cpp-httplib are vendored in `third_party/`.

## Docs

- [README.md](README.md): the capabilities, how an app uses them, building alone, releases.
- [docs/BUILD.md](docs/BUILD.md): what a build's root sets, the options this repository reads, the parts alone.
- `docs/capability-<name>.md`: each capability's modules, targets, formats and vectors. Read the one you change.
- [docs/FUZZ.md](docs/FUZZ.md): the decoders of outside bytes, who can send them, and their fuzz targets.
- [third_party/README.md](third_party/README.md): the vendored code and its local patches.

## Build, test and checks

```bash
cmake -S . -B build && cmake --build build -j && ctest --test-dir build -j
```

Before a pull request, the lint job's checks (`.github/workflows/build.yml`): `python3
scripts/check/check_capability_edges.py`, `check_module_deps.py`, `check_test_subdirs.py`,
`check_third_party_notices.py`, `check_log_text.py`, and `scripts/check/check_base_public_libs.sh`,
`check_owner_runners.sh`, `check_platform_ifdefs.sh`, `check_shareable_channels.sh`, `check_common_cmake_copies.sh`,
`check_private_infra.sh` and `check_format.sh`. CI also builds and tests Linux, Windows and macOS, runs every test under
ASan and UBSan, runs the fuzz targets under libFuzzer (docs/FUZZ.md), configures each supported mode, and builds the
consumers in `cmake/consumers/`.

## Rules here

- **The capability order holds:** `product` and `people` build on `base`, `payment` on `base` and `people`, and `net`
  on `base`, `people` and `payment` (a paid relay's quote and payment request); `payment` never uses `net`. A module's
  `internal/` headers are its own. The edge checks enforce both; fix an edge, don't list it.
- **TLS keeps certificate and hostname verification.** A change to curl's or TLS settings is checked in the generated
  `curl_config.h` on every platform it touches, iOS included: a build that compiles does not prove HTTPS works.
- **Vendored patches survive a re-import:** curl's two CMake patches and the cpp-httplib fork are listed in
  `third_party/README.md` and `UPSTREAM.json`.
- **`pp::http` needs Windows 10** (`_WIN32_WINNT` unset or `0x0A00` and up); the rest of core builds for older Windows.
- **Tests:** core's own test folders come in through `pp_core_add_own_test_subdirectory` (`PP_CORE_BUILD_TESTS`);
  `PP_CORE_TESTING` is the setup a consumer's tests use (googletest, the vectors, the `testing/` kits).
- **Signed and stored formats are frozen;** their vectors live in pp-specs and are written here by
  `PP_WRITE_<NAME>_VECTORS` (each capability doc names its own).
- **A decoder of bytes someone else wrote has a fuzz target** (pp-specs cpp-source-layout CS027): a new one gets its
  target and its line in [docs/FUZZ.md](docs/FUZZ.md) in the same change; a fault the targets find is fixed and its
  input kept among the seeds.
- **This repository is public:** `check_private_infra.sh` refuses a private deployment's detail.
- **A log line, and an error's text, writes a person's id through `LogId` and an address through `LogAddress` or
  `LogHostPort`** (pp-cpp-common's `common/LogText.h`; pp-specs cpp-source-layout CS029, CS031); a relay's origin is not
  known to be published. `check_log_text.py` checks the log lines; review checks the error texts.

## Common tasks

| Task | Where to look |
|------|---------------|
| Change a capability | `src/core/<module>/`, `docs/capability-<name>.md` |
| Add a test folder | `pp_core_add_own_test_subdirectory(tests)` in the module's `CMakeLists.txt` |
| Change what a consumer sees | `cmake/`, [docs/BUILD.md](docs/BUILD.md), `cmake/consumers/` |
| Re-import curl | `scripts/vendor/vendor_import.sh`, [third_party/README.md](third_party/README.md) |
| Release | README, "Releases": version bump last, tag the green merge commit |
