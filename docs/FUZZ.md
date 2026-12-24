# Fuzz targets

Every decoder of bytes someone else wrote has a fuzz target in the repository that owns it (pp-specs
cpp-source-layout [CS027, § 15](https://github.com/people-post/pp-specs/blob/main/programs/cpp-source-layout/README.md#15-bytes-from-outside)).
This file lists pp-cpp-core's decoders by who can send the bytes, strangers first, with their targets. The work is
done when no decoder is without one.

## Running them

The targets are built by pp-cpp-common's `pp_fuzz_target()` (its `docs/FUZZ.md`), through
`pp_core_add_fuzz_target()` (`cmake/PpCoreTesting.cmake`) in a module's `tests/CMakeLists.txt`: the target
`pp_core_fuzz_<kind>`, its source `tests/fuzz/<kind>_fuzz.cpp`, its seeds `tests/fuzz/<kind>/`.

```sh
CC=clang CXX=clang++ cmake -S . -B build-fuzz -G Ninja -DCMAKE_BUILD_TYPE=Release -DPP_FUZZ=ON \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined,fuzzer-no-link -fno-sanitize-recover=undefined -fno-omit-frame-pointer" \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined,fuzzer-no-link -fno-sanitize-recover=undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
cmake --build build-fuzz --target pp_fuzz_targets
ctest --test-dir build-fuzz -L fuzz --output-on-failure
```

In that build (the `fuzz` job of every pull request) each target runs its seeds and then a fixed number of inputs from
a fixed seed. In every other build, on every system, each replays its seeds as a test. `PP_FUZZ_SEARCH_SECONDS=<n>`
for `ctest -L fuzz` searches n seconds from a new seed instead.

A target calls the decoder as its caller does, so one target covers the readers below it. A decoder that needs the
receiver's side (a relay's id, the key a record must be signed with, the time) reads it from the input: the input is
one JSON object holding that side and the record, so a seed made from the pp-specs vectors passes the signature and the
search reaches past it.

## Seeds

`scripts/fuzz/make_seeds.py <vectors dir>` writes the seeds made from the pinned pp-specs vectors, the files named
`vec-*`, the same bytes every time:

```sh
python3 scripts/fuzz/make_seeds.py build-fuzz/_deps/pp_specs-src/vectors
```

Every other seed is written by hand from the module's tests, or is an input kept after a fault: it is named for what
it found and stays for good. Seed folders are bytes (`.gitattributes`).

## The decoders and their targets

### Bytes anyone can send

| Who sends it | Decoder | Target |
|---|---|---|
| Anyone who reaches a status port | `HandleStatusHttpRequest` (the token, the routes and their guards; the HTTP layer is the server's) | `status_http_request` |
| Any relay a URL names | `ParseRelayIdentity`, then `ReceiveRelayCertificateB64` as `RelayPins` takes the answer; `RelayRefusalCode` of an error body | `relay_identity` |
| Any relay | `ReceiveRelayCertificate` (versions 1 and 2), `DecodeRelayCertificateBody` (round trip), and `SignedBlobReader` below them | `relay_certificate` |
| Anyone, to a relay | `ReceiveRelayInvite`, `ReceiveRelayOfferSet`, `ReceiveRelayEndSet`, the `*FromJson` and `ReadSigned*` readers below them (round trips), `RelayMembershipOf` | `node_relay_records` |
| Anyone, to a serving node | `ReceiveProviderReceipt`, `ReceiveProviderReceiptRevoke` (round trips), `ProviderReceiptSigner::Parse` | `provider_receipt` |
| Anyone, to a relay | `ReceiveRelayGrant`, `RelayGrantFromJson` (round trip) | `relay_grant` |
| Anyone (a registration, a card file, a directory row) | `ReceiveAccountCard`, `AccountCardFromJson` (round trip), `IsNewerAccountCard`, `KeyCardFromJson`, `VerifyKeyCard` | `account_card` |
| Any peer over Amp | `DecodeAccountCardRequest`, `DecodeAccountCardReply` (round trips), the reply's card checks | `account_card_messages` |
| Anyone (directory rows, cards) | `ReceiveKemBinding`, `VerifyKemBinding` | `kem_binding` |
| Anyone (every signed record) | `ReadTypedBlob`, `ReadTypedBlobB64` (round trip); `HybridKem::Decapsulate` reads its key_init with them | `typed_blob` |
| Anyone (a store's requests and answers) | `BlobId::Parse`, `BlobId::FromRaw`, `ReadBlobProof` (round trips) | `blob_id` |
| The org backend | `ParseClientCompatDocument`, `ParseSemverCore`, `MeshNodeHitsFromDirectoryJson`, `DirectoryHitFromJson`, `ReadDirectoryRowKeys`, `TryPeopleDiscoveryBlocksFromToolJson` | `backend_answers` |
| A node's answer, a chat line | `FindRelayLink`, `FindNodeClaimCode` (round trips) | `relay_link` |

### Bytes from a contact, a relay we chose, or a server we sign in to

| Who sends it | Decoder | Target |
|---|---|---|
| Our relay | `ReadRelayOffersAnswer`, `ReadRelayOffers` (the first entry per known `who` checked, the rest dropped unchecked) | `relay_answers` |
| Our relay | `StoreHoldAnswerFromJson`, `StoreUsageFromJson`, `StoreListPageFromJson`, `StoreNeedFromJson`, `RelayOwnerStatusFromJson`, `RelayOwnerMembersPageFromJson`, `RelayPayQuoteFromJson`, `RelayLimitsFromJson` (round trips) | `relay_answers` |
| Our relay | `RelayStoreTransfer::Get`: on Amp the answer frames (`ReadAnswer`, `RelayStoreAmp.cpp`); over HTTPS the answer that gives each chunk's URL (`StartReads`, and `ReadUrl` and `ReaderTakes` on each URL, `RelayStoreHttps.cpp`). Its byte_length is bounded by the caller's options; a chunk's bytes, from whatever host, are checked against the id before they are used | none yet |
| The locker server | `ReceiveRecord`, `RecordFromJson` (round trip) | `account_locker_record` |
| The locker server | `LockerRecordFromJson` | `relay_answers` |
| A contact | `PaymentPromiseCodec::Decode` (round trip) | `payment_promise` |
| A contact's card | `ReadAmpRelays`, `ReadDeliveryMode`, `ReadOwnedRelays`, `ReadDeviceFeatures` | `card_ext` |
| A contact (sealed payloads) | `EncryptedPayload::DecodeBlob` (round trip), `DecodeBase64` | `sealed_payload` |
| A new device, through a relay | `OpenLinkReply`, to the pp-specs link_handshake vectors' offer | `link_reply` |
| A contact (attachments) | `ReadImageHeaderBytes`, `StripJpegLocation` (stripping twice is stripping once) | `image_header` |

### Files and links the user opens or pastes

| Who sends it | Decoder | Target |
|---|---|---|
| A pasted or opened card | `ReadCardFile`, `FindCardText` (round trips through `CardFileJson`, `CardText`), `ReadCardFileChecked` | `card_file` |
| An operator's file | `ReadCertificateFile` (round trip), `ReadSharedFile` | `shared_file` |
| A link the user types | `ParseRelayOrigin`, `ParseRelayLink` (what is taken parses as itself) | `relay_origin` |
| A wallet's QR or paste | `ReadPayRequest`, `ReadPayDecimal`, `ReadPayReference` (round trips) | `pay_text` |
| A scanned link offer | `ReadLinkOffer`, `FindLinkPayload` (round trip) | `link_offer` |
| The user's recovery phrase | `DecodeRecoveryPhrase` (round trip) | `recovery_phrase` |

Not listed, because the program wrote the bytes itself or they are its configuration: the stores (relays, pins,
receipts, inbox cursors, promises, contacts, identity, profiles), the client-compat cache, `ParseStatusHttpBind`, the
environment readers, and the decrypted locker state. `HttpClient` has no parser of its own: curl reads HTTP, and core
takes the body under its byte cap.
