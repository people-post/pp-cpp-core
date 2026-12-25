# `src/core/base`

The base's helpers: small utilities every capability may use, and the lines that may leave the device. Namespace
`pp::core`; CMake `pp_core_base` (`pp::core_base`); included as `"core/base/…"`.

**Rule:** base depends only on [`../types/`](../types/) (`pp_core_types`, and through it
[`pp-cpp-common`](https://github.com/people-post/pp-cpp-common)). It includes nothing else from `src/core/`.

---

## Layout

| Path | Contents |
|------|----------|
| *(root)* | Small utilities: `StartupTiming` (deprecated names for pp-cpp-common's `common/StartupTiming.h`, until a later major: kept in v8.0.0), `ArgsText`, `BoundedRead`, `ByteRateLimiter`, `DeviceName`, `ImageMetadata`, `Iso8601`, `PathUtf8`, `ShareableLine` + its channels `Metrics` / `Diag` (lines that may leave the device; deprecated names for pp-cpp-common's `common/ShareableLine.h`, `Diag.h`, `Metrics.h`, until a later major: kept in v8.0.0), `Secret` (`SecretText`: a secret that cannot be logged), `ProductIdentity` (the names the app hands core: folder, log file, log tag, crash-dump title, upgrade page), `RenamedEnv` (a renamed environment variable: the new name, else the old one with a warning), `EnvRead` (typed reads of a host's environment: on/off, counts and durations in range, a count under its old name; a bad value keeps the setting, warned) |
| `internal/` | `LengthPrefixedCodec` (u64-BE length + body) |
| `testing/` | Test helpers: `VectorFile` (a frozen JSON vector file), `ScopedEnv` (an environment variable for one scope), `TeardownLikeTheApp` (frees owners the way the app does at quit) |
| `tests/` | Unit tests (CTest label `capability:base`) |

Vocabulary and ports (`CommonNames`, `ProtocolIds`, `EmojiKey`, `ContextBudget`, `MeshConfig`, `ServiceEndpoints`,
`SchemaVersion`, `SecureBlobStore`, `HttpTransport` …) live in [`../types/`](../types/).
`CommonNames` imports `pp::common` into `pp::core` and aliases `mesh::` to `pp::mesh`.

---

## What belongs here

| Put it in base when… | Put it elsewhere when… |
|----------------------|------------------------|
| Two+ capabilities need the same small helper without owning lifecycle | Something **owns** durable state, I/O, or a non-trivial algorithm |
| It is a header-light helper with no product ownership | It talks to curl, a database or the platform |
| — | It is a shared **name** (id, enum, narrow DTO, port): `../types/` |

**Testing:** prefer **unit** coverage for helpers.

---

## Independence

All units in this folder are peers: no cycles. Prefer new files over growing umbrellas.

---

## Adding code

1. Confirm it is not orchestration (that belongs to the caller).
2. Confirm it includes only `core/base/`, `core/types/`, pp-cpp-common and pp-cpp-crypto.
3. No forwarding headers: call sites include the file's own path.
