# pp-cpp-core

The capabilities every people-post app builds on: a capability lives in the lowest repo all its users already pin, and
these five are pinned by every app. The node services left in v3.0.0 for a node's own library, with the Amp and mesh
pins: core is the person's world with no mesh host and no Amp. v4.0.0 carries the host's limits in the mesh config
(`mesh.limits`, pp-cpp-mesh-types v2.0.0): `mesh.capacity.links` left for `mesh.limits.max_links`
([product](docs/capability-product.md)). v5.0.0 names no app: the app sets its product identity (folder, log, crash
title, upgrade URL) at startup, the runtime variables are `PP_*` (the old `PP_BROWSER_*` read with a warning), and the
backend's names are neutral. v8.0.0 ends the people directory's move (pp-specs programs/dependency-graph DG008): its
words are core's own ([people](docs/capability-people.md)), pp-cpp-mesh-types v3.0.0 is pinned, the forwarding headers
and the readers' mesh-client constructors of v7.25.0 are gone, and the live paths' timers are the host's settings, not
`MeshLimits`' ([product](docs/capability-product.md)). v8.1.0 starts path and relay choice's move out of core (DG010):
`people/ContactPeerSets.h` gives the address book as plain PeerId sets and rows. v8.2.0: an import (a link or a restore
from the phrase) never replaces an account the profile holds, one imported onto it or registered at a relay from it
(`LocalIdentity::account_held`), and refuses with `Err::Auth::ProfileHoldsOtherAccount`; through the engine, a locked
profile is unlocked with the PIN given. v9.0.0 ends that move: path and relay choice are no longer core's, `people/`
names nothing of the mesh, and every deprecated name is gone ([Moving a pin to v9.0.0](#moving-a-pin-to-v900)).
v9.1.0: a provider receipt is kept only from its own provider's registrar (`ProviderReceipts::Keep` with the provider or
its authority; a renewal always), and no relay offer older than the newest seen is taken (`RelayOfferMarks`, read by
`ReadRelayOffersAnswer` and `RelayPaymentClient::OffersAnswer`; such an offer is `older_than_seen`, not free).
v9.2.0: the files relay's sizes are read and added without wrapping (a size no space could hold plans no deletion),
and `ByteRateLimiter` is deprecated; it goes at the next major.
v9.2.1: builds with GCC 12 and its warnings as errors (no behaviour change).
v9.3.0: `PeerCards::SetOnKeptChanged` tells one listener, with the account, when a keep changes what is kept of it
(its first card too; a card that only came another way does not).
v9.4.0: `PeerCards` keeps which of the newest card's devices proved themselves (`NoteDeviceProven`,
`PeerCardRecord::proven_devices`); a newer card that leaves a device out drops its proof.
v9.5.0: `PeerAccountBook` keeps what it learns in memory only (no contact write): five PeerIds per account, newest
first, and 1024 accounts, never dropping one its owner says is in use (`SetInUse`). `ContactPeerIds`,
`FriendlyPeerIds` and `BuildContactDisclosureSets` are deprecated; they go at the next major.
v9.5.1: a registrar's or node's `retry_after_s` is taken at a day at most, and so is a stored retry pause read back;
the background poll's rate limit runs on the monotonic clock.
v9.6.0: ends a giver set are judged by the reader's clock: a relay grant issued more than `kRelayGrantClockSkewMs` ahead
is not valid yet, the locker keeps no grant row ending further ahead than a grant lasts (over the cap, the latest
ending stay), and a payment promise is not accepted once its end has passed.
v9.7.0: `PeerCards::NoteDeviceProvenForCard` proves a device for a proof that names its card: only under the newest
kept card, exactly, so no device's clock is compared with another's. `NoteDeviceProven` stays for a proof that names
none.
v9.7.1: the test wrapper (`scripts/test/private_tmp.sh`) writes to stderr what a test listing and the machine are
doing when the listing is still running 2 s and 4 s after its start (Linux), so a discovery timeout has a cause in
the log.
v9.7.2: our own account card is issued from one view of the identity: `OwnCards::Card()` reads it under the lock it
issues under, and `Learn()` writes the newest card's nickname and floor before it releases that lock.

| Capability | What | Used by |
|------------|------|---------|
| [`base`](docs/capability-base.md) | The shared vocabulary and mechanisms: runtime, TLS, errors, diagnostics, crypto formats, identity | everything |
| [`product`](docs/capability-product.md) | The headless product base the apps use: backends and what is compiled in for them, paths, profiles, the build's identity | apps only |
| [`people`](docs/capability-people.md) | Identity: keys, cards, contacts, devices, the locker format | the apps, serving nodes, the operator app |
| [`payment`](docs/capability-payment.md) | Payment promises every paid service uses, and the unit amounts are in | the apps (a serving node's paid offers next) |
| [`net`](docs/capability-net.md) | The backend client: registration, directory, blobs, push; relay certificates and pins | the apps, serving nodes, the operator app |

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
which `product` reads). The app's pin list owns every library's version. What the app's root sets for its whole build
(build type, MSVC runtime and definitions) and what this repository reads are in [docs/BUILD.md](docs/BUILD.md).

Core names no app. At startup, before it reads a path, opens the log or installs the crash handler, the app sets the
names core writes for it (`SetProductIdentity`, [`core/base/ProductIdentity.h`](src/core/base/ProductIdentity.h)): its
per-user folder, log file, platform log tag, crash-dump title and upgrade page. Unset, they are neutral (`pp`,
`pp.log`, `pp`, `pp crash dump`, no upgrade page); an app keeps the names it shipped with, or its users' files move.
The runtime variables are `PP_ORIGIN`, `PP_RELAY_ID`, `PP_PIN`, `PP_CA_BUNDLE` and `PP_BACKEND_LLM_STREAM_URL`; their
former `PP_BROWSER_*` names are still read, with a warning, when the new one is not set.

A build that only needs the card (pp-specs `contracts/sharing`), such as the ledger's client, includes
`cmake/PpCoreCard.cmake` instead, after its own pp-cpp-common and pp-cpp-crypto: it adds `pp_core_people_card` and the
modules it links, with no pp-cpp-mesh-types, curl or OpenSSL. `cmake/consumers/card` is such a build, run by CI.
`cmake/PpCoreIdentity.cmake` does the same for identity (`pp_core_identity`: the account, its keys, the card and its
entries, the device's id, and checking them), on the card; `cmake/consumers/identity` is its build, run by CI.

A wallet that pays a relay's quote (pp-specs `contracts/relay/PAYMENT.md`) includes `cmake/PpCorePaymentCodec.cmake`
after its own pp-cpp-common: it adds `pp_core_payment_codec`, the `pp-pay/1:` reference and the `pp-pay-v1:` payment
request, on pp-cpp-common alone. `cmake/consumers/payment-codec` is such a build, run by CI.

A build that only needs HTTP (a server, WebSockets, a plain client) includes `cmake/PpCoreHttp.cmake`: it adds
`pp_core_http` (`pp::http`), pp's fork of cpp-httplib 0.32 ([third_party/cpp-httplib](third_party/cpp-httplib/README.md)),
with nothing else of this repository. Plain HTTP by default; `PP_CORE_HTTP_TLS` (pp-cpp-crypto's BoringSSL) and
`PP_CORE_HTTP_ZLIB` turn on TLS and gzip. Each is a public definition on `pp_core_http`, so it holds for the whole
build: every target there that links `pp::http` gets the same library. It needs Windows 10 or later (`_WIN32_WINNT`
unset, or `0x0A00` and up). `cmake/consumers/http` is such a build, and `cmake/consumers/http-tls` one with TLS (an
HTTPS round trip on a certificate handed over as PEM in memory), both run by CI.

## Building it on its own

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
ctest --test-dir build -j
```

Headless, on Linux, macOS and Windows (CI builds and tests all three); `-DPP_CAPABILITIES=<names>` builds fewer. An
app's build (`-DPP_HEADLESS=OFF`) adds what only apps use; CI builds and tests it on Linux, also under ASan + UBSan.
The phones build these through an app. It pins pp-cpp-common, pp-cpp-crypto, pp-cpp-mesh-types, pp-cpp-third-party
(zlib, googletest) and pp-specs ([`cmake/PpPins.cmake`](cmake/PpPins.cmake)) and vendors curl and cpp-httplib
([`third_party/`](third_party/README.md)).

## History

The code came from the first app with its history since it moved into that app's `capabilities/` folder, and is in
`src/core/` since v1.0.0; its earlier history, under `src/`, is in the app's repository. The cmake helpers are
`pp_core_*`.

## Releases

`main` only; a release is a tag `vX.Y.Z` on `main`. The version is bumped in the PR that makes the release, as its last
commit (`project(... VERSION ...)` in `CMakeLists.txt`), not in a PR of its own; the merge commit is tagged `vX.Y.Z`
once every check of that PR has passed.

### Moving a pin to v9.0.0

What goes, and what to use instead (pp-specs programs/dependency-graph DG010 says where each name of path and relay
choice went):

- **Path and relay choice:** `core/people/MeshHopPolicy.h`, `RelaySetRules.h`, `MeshNodeReputation.h`,
  `LastGoodRelayStore.h` and `ContactAddressDisclosure.h` are gone. The address book's half is
  `core/people/ContactPeerSets.h`: `ContactPeerIds`, `FriendlyPeerIds`, `ContactHopRows` and
  `BuildContactDisclosureSets`. `PeerIdFromContact(s)` and `IsContactPeerId` are `ContactIdentity.h`'s.
- **Link pp-cpp-mesh-types where you include it.** `pp_core_people` and `pp_core_people_peers` no longer link it.
- **`core/base/Diag.h`, `Metrics.h`, `ShareableLine.h` and `StartupTiming.h`** are gone: include pp-cpp-common's
  `common/Diag.h`, `Metrics.h`, `ShareableLine.h` and `StartupTiming.h`, and spell the names `pp::logging::`.
- **`ProfileSecretsEngine::Vault()`** is gone: `VerifyPin` checks a PIN, `UnlockedDek` gives the key, `HasVault` and
  `IsUnlocked` the state, `Unlock` a first run's vault, `ChangePin` a new PIN.
- **`LinkDeviceCoordinator::ImportAccount` on the vault** is gone: the engine's overload.
- **`NodeClaimClient::ClaimTook`** is gone: `ClaimedBy`.
- **`RecoveryKeys::relay_operator_seed`** is gone: each node's operator key is `DeriveRelayOperatorSeed`'s. Its label,
  `relay-operator`, is retired and never reused.
- **`core/people/RetiredKeychainBackup.h`** and **EnvRead.h's top-level `WarnNotAWholeNumber`** are gone, with no
  replacement.

### Moving a pin to v8.0.0

Pin pp-cpp-mesh-types v3.0.0 with it. Then:

- **Link pp-cpp-mesh-types where you include it.** `pp_core_types` no longer links `pp_mesh_types`: a library that
  includes `mesh/types/` and linked only core's types links `pp_mesh_types` itself.
- **The people words are core's.** Spell `ContactId`, `ContactIdKind`, `ProfileIconRef`, `DirectoryHit` and the device
  row `DirectoryDevice` (mesh-types' `DirectoryEndpoint` in a hit) as `pp::core`'s, from
  `core/directory/DirectoryWords.h`, and the helpers as `PreferredDirectoryDevice` and `FlattenDirectoryDevices`.
  `mesh::DirectoryEndpoint` stays the node list's (`MeshNodeHit`).
- **A directory backend is an `IDirectoryBackend`** (`core/net/IDirectoryBackend.h`): what `FailoverDirectoryClient`
  takes, `SwitchableDirectoryClient::SetBackend` takes and `OrgBackendClients::directory` holds. A reader of people
  takes `IPeopleDirectory`; `mesh::IDirectoryClient` has only the node list.
- **Removed headers:** `core/types/MeshConfig.h` (use `core/product/MeshConfig.h`), `core/people/AccountKeyResolver.h`
  (use `core/net/AccountKeyResolver.h`; `OwnCards.h` no longer includes it), `core/people/types/DirectoryJson.h` (use
  `core/directory/DirectoryCodecs.h`), `core/directory/MeshDirectoryAsPeople.h`.
- **Removed constructors:** `DirectoryShadowCache` and `AccountKeyResolver` no longer take a mesh-only client; pass an
  `IPeopleDirectory`.
- **The live paths' timers** are `MeshConfig::path_timers` only; `MeshLimits` has none. The config file does not
  change, and `reconnect_window_ms` in it is ignored and not written back.
- **A device's relays** are read within the codec's bound (`DirectoryCodecs.h`), not by the mesh's rule; apply the
  mesh's `NamedRelays` where a row becomes the mesh's input.
