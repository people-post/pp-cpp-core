// The card's vectors (pp-specs contracts/sharing/CARD.md § Vector cases; programs/cards SC010): the fingerprints of
// seeded keys and their Account IDs, the signing bytes of `ledger-key` and `relay-host`, and text and file cases, each
// with the verdict its reader reaches and each entry's outcome. Every implementation reads pp-specs'
// vectors/card_vectors.json; PP_WRITE_CARD_VECTORS=<path> writes a fresh one.
//
// ML-DSA signing is hedged: signatures (the entries' and the account cards') differ between runs and are compared out;
// the committed ones must read as each case says. Cases are read as an app that shows contacts reads them
// (ReadCardFileChecked, CardMessaging.h: a `messaging` entry's account card checked), so this test is people's, not
// the narrow card target's.

#include "core/people/CardMessaging.h"
#include "core/people/CardKeys.h"
#include "core/people/card/Card.h"

#include "core/base/testing/VectorFile.h"
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/HybridKem.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/Sha256Hex.h"
#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"
#include "crypto/PeerId.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using test::VectorFile;
using test::WithoutKeys;

const VectorFile kFile{PP_CARD_VECTORS_PATH, "PP_WRITE_CARD_VECTORS"};
/** The fields that hold a hedged signature, or a blob that carries one. */
const std::set<std::string> kSigned = {"signature_b64", "card_signature_b64", "kem_binding_b64"};

/** The reader's clock (2026-12-04T00:00:00Z); entries are issued a day before. */
constexpr int64_t kNowMs = 1796342400000;
constexpr int64_t kIssuedAt = kNowMs - 24LL * 60 * 60 * 1000;

struct SeededKey {
  std::string name;
  uint8_t seed = 0;
  MlDsaKeyPair pair;
  ByteVector kem;
  ByteVector typed;

  static SeededKey Of(const std::string& name, const uint8_t seed) {
    SeededKey key{.name = name, .seed = seed};
    key.pair = MlDsa::GenerateKeyPairFromSeed(ByteVector(pp::crypto::kMlDsa65SeedBytes, seed)).value();
    key.kem = HybridKem::GenerateKeyPairFromSeed(ByteVector(64, seed)).value().public_key;
    key.typed = TypedSigningPublicKey(key.pair.public_key).value();
    return key;
  }
  std::string AccountId() const { return AccountIdFromMlDsaPublicKey(pair.public_key).value(); }
  std::string PeerId() const { return pp::crypto::PeerIdFromMlDsaPublicKey(pair.public_key).value(); }
  CardSignFn Signer() const {
    return [secret = pair.secret_key](const ByteVector& bytes) { return MlDsa::Sign(secret, bytes); };
  }
  AccountRawSignFn RawB64Signer() const {
    return [secret = pair.secret_key](const ByteVector& bytes) -> Roe<std::string> {
      auto signature = MlDsa::Sign(secret, bytes);
      if (!signature) {
        return signature.error();
      }
      return Base64Encode(*signature);
    };
  }
  /** The account's card (v5): this key as its one device, no relays. */
  Object AccountCardJson() const {
    const AccountCardDevice device{
        .peer_id = PeerId(),
        .signing_public_key_b64 = Base64Encode(typed),
        .kem_public_key_b64 = TypedKeyB64(pp::crypto::BlobKind::kKemPublicKey, Base64Encode(kem)).value()};
    AccountCard card{
        .keys = MakeKeyCard(AccountId(), Base64Encode(pair.public_key), Base64Encode(kem), RawB64Signer()).value(),
        .nickname = name,
        .devices = {device},
        .issued_at = kIssuedAt};
    return AccountCardToJson(SignAccountCard(std::move(card), RawB64Signer()).value());
  }
};

/** The seeded keys: three of pp-specs seeded_keygen_vectors.json, then the account, the relay host's two, another. */
struct World {
  SeededKey operator1 = SeededKey::Of("operator-1", 0x01);
  SeededKey operator2 = SeededKey::Of("operator-2", 0x02);
  SeededKey operator3 = SeededKey::Of("operator-3", 0x03);
  SeededKey alice = SeededKey::Of("alice", 0x81);
  SeededKey host_transport = SeededKey::Of("host-transport", 0x83);
  SeededKey host_signing = SeededKey::Of("host-signing", 0x84);
  SeededKey other = SeededKey::Of("other", 0x85);

  std::vector<const SeededKey*> All() const {
    return {&operator1, &operator2, &operator3, &alice, &host_transport, &host_signing, &other};
  }
};

const World& W() {
  static const World world;
  return world;
}

const std::string kName = "Alice Chen";

/** A device's PeerId: the PeerId of a key of `n` repeated (only its form matters to a hint). */
std::string DevicePeerId(const uint8_t n) {
  return pp::crypto::PeerIdFromMlDsaPublicKey(ByteVector(pp::crypto::kMlDsa65PublicKeyBytes, n)).value();
}
const RelayId kRelayId = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x42)).value();

// --- Entries --------------------------------------------------------------------------------------------------------

Object Parsed(const std::string& json) {
  return ParseObject(json).value();
}

CardLedgerKey LedgerKeyFields(const int64_t issued_at = kIssuedAt) {
  return CardLedgerKey{.role = "owner", .public_key = W().alice.typed, .issued_at = issued_at};
}

CardRelayHost RelayHostFields(std::vector<std::string> bindings = {"amp"}, const SeededKey* transport = nullptr) {
  const SeededKey& t = transport ? *transport : W().host_transport;
  return CardRelayHost{.peer_id = t.PeerId(),
                       .transport_key = t.typed,
                       .signing_key = W().host_signing.typed,
                       .bindings = std::move(bindings),
                       .issued_at = kIssuedAt};
}

CardMessaging MessagingEntry(const bool with_card = true) {
  CardMessaging messaging{
      .account_id = W().alice.AccountId(),
      .reach = {CardReach{.relay = RelayAddress{.origin = "https://relay.example.org/api/relay", .relay_id = kRelayId}},
                CardReach{.node_relay = CardNodeRelay{.peer_id = W().host_transport.PeerId(),
                                                      .relay_id = kRelayId,
                                                      .addrs = {"/ip4/192.168.1.20/udp/4001/quic-v1/p2p/" +
                                                                W().host_transport.PeerId()}}},
                CardReach{.device = W().alice.PeerId()}}};
  if (with_card) {
    messaging.account_card = W().alice.AccountCardJson();
  }
  return messaging;
}

const CardLedgerAccount kLedgerAccount{.network_id = "pp-testnet-1", .account = 1048576};

/** The card's file JSON, as an object. */
Object FileOf(const std::string& name, const std::vector<CardEntry>& entries) {
  return Parsed(CardFileJson(Card{.name = name, .entries = entries}).value());
}

/** `file` with entry `index` edited. */
Object EditEntry(Object file, const size_t index, const std::function<void(Object&)>& edit) {
  Array entries = *file.getArray("entries");
  Object entry = *asObject(entries.elements.at(index));
  edit(entry);
  entries.elements[index] = ObjectValue(std::move(entry));
  file.set("entries", ArrayValue(std::move(entries.elements)));
  return file;
}

std::string TextOf(const Object& json, const std::string& prefix = kCardTextPrefix) {
  const std::string body = DumpJson(json);
  return prefix + Base64UrlEncode(ByteVector(body.begin(), body.end()));
}

/** A text form's JSON of exactly `size` bytes: one ledger-account entry and an unknown key `pad`. */
Object TextJsonOfSize(const size_t size) {
  Object json;
  json.set("name", kName);
  json.set("entries", ArrayValue({ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"n","account":"1"})"))}));
  json.set("pad", "");
  const size_t base = DumpJson(json).size();
  json.set("pad", std::string(size - base, 'x'));
  return json;
}

// --- Reading a case -------------------------------------------------------------------------------------------------

/** How a reader reads `input` (a text or a file): the verdict, each entry's outcome, the entries dropped. */
Object Outcome(const std::string& input, const bool text) {
  Object out;
  Roe<CardRead> read = text ? FindCardText(input) : ReadCardFileChecked(input, kNowMs);
  if (!read) {
    out.set("verdict", AppError::IsNewerFormat(read.error()) ? "update_needed" : "refused");
    return out;
  }
  const std::vector<CardDropped>& dropped = read->dropped;
  std::vector<Value> entries;
  for (const CardEntry& entry : read->card.entries) {
    const auto* messaging = std::get_if<CardMessaging>(&entry);
    Object row;
    row.set("type", CardEntryType(entry));
    const auto* key = std::get_if<CardLedgerKey>(&entry);
    const auto* host = std::get_if<CardRelayHost>(&entry);
    const bool unsigned_key = (key && !key->SignedByHolder()) || (host && !host->SignedByHolder());
    row.set("outcome", std::holds_alternative<CardOtherEntry>(entry) ? "skipped"
                       : unsigned_key                                ? "unsigned"
                                                                     : "accepted");
    if (messaging) {
      row.set("reach_kept", static_cast<int64_t>(messaging->reach.size()));
    }
    entries.push_back(ObjectValue(std::move(row)));
  }
  if (entries.empty()) {
    out.set("verdict", "refused");
    return out;
  }
  out.set("verdict", "accepted");
  out.set("card_name", read->card.name);
  out.set("entries", ArrayValue(std::move(entries)));
  std::vector<Value> dropped_rows;
  for (const CardDropped& d : dropped) {
    Object row;
    row.set("index", static_cast<int64_t>(d.index));
    row.set("type", d.type);
    dropped_rows.push_back(ObjectValue(std::move(row)));
  }
  out.set("dropped", ArrayValue(std::move(dropped_rows)));
  return out;
}

struct Case {
  std::string name;
  std::string description;
  /** The verdict the contract gives it: accepted, refused, update_needed. */
  std::string verdict;
  /** A text case's text, or a file case's file (as an object, or as text when it is not one). */
  std::optional<std::string> text;
  std::optional<Object> file;
};

std::vector<Case> TextCases() {
  const Card card{.name = kName, .entries = {MessagingEntry(false), kLedgerAccount}};
  const std::string text = CardText(card).value();
  Object not_carried;
  not_carried.set("name", kName);
  not_carried.set(
      "entries",
      ArrayValue(
          {ObjectValue(Parsed(R"({"type":"ledger-key","role":"owner"})")),
           ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"pp-testnet-1","account":"1048576"})"))}));
  Object unknown_type;
  unknown_type.set("name", kName);
  unknown_type.set(
      "entries",
      ArrayValue(
          {ObjectValue(Parsed(R"({"type":"future-entry","x":1})")),
           ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"pp-testnet-1","account":"1048576"})"))}));
  Object locator;
  locator.set("account_id", W().alice.AccountId());
  locator.set("nickname", "alice");
  locator.set("devices", ArrayValue({Value(W().alice.PeerId())}));
  Object relay;
  relay.set("origin", "https://www.brief.global/api/relay");
  relay.set("relay_id", kRelayId.ToString());
  locator.set("relay", ObjectValue(relay));
  return {
      {.name = "text_round_trip",
       .description = "messaging (relay, node_relay and device hints) and ledger-account, encoded and read back",
       .verdict = "accepted",
       .text = text},
      {.name = "text_inside_words",
       .description = "the same card inside a line of words: it ends at the first non-base64url character",
       .verdict = "accepted",
       .text = "Hi! Add me: " + text + ". See you"},
      {.name = "text_1536_bytes",
       .description = "JSON of exactly 1536 bytes (an unknown key pads it)",
       .verdict = "accepted",
       .text = TextOf(TextJsonOfSize(kMaxCardTextJsonBytes))},
      {.name = "text_1537_bytes",
       .description = "JSON of 1537 bytes: over the bound",
       .verdict = "refused",
       .text = TextOf(TextJsonOfSize(kMaxCardTextJsonBytes + 1))},
      {.name = "text_ledger_key_not_carried",
       .description = "a ledger-key entry in the text form is dropped; the ledger-account entry holds",
       .verdict = "accepted",
       .text = TextOf(not_carried)},
      {.name = "text_not_json",
       .description = "the prefix and base64url of something that is not a JSON object",
       .verdict = "refused",
       .text = std::string(kCardTextPrefix) + Base64UrlEncode(ByteVector{'[', '1', ']'})},
      {.name = "contact_locator_v1",
       .description = "pp-browser-contact-v1: read as a card with one messaging entry: nickname as name, the relay "
                      "and devices as hints",
       .verdict = "accepted",
       .text = TextOf(locator, "pp-browser-contact-v1:")},
      {.name = "text_unknown_entry_type",
       .description = "an entry type the reader does not know, in the text form: dropped (a text is never saved again)",
       .verdict = "accepted",
       .text = TextOf(unknown_type)},
  };
}

Object WithName(Object file, const std::string& name) {
  file.set("name", name);
  return file;
}

std::vector<Case> FileCases() {
  const World& w = W();
  const CardLedgerKey key = SignCardLedgerKey(kName, LedgerKeyFields(), w.alice.Signer()).value();
  const CardRelayHost host = SignCardRelayHost(kName, RelayHostFields(), w.host_signing.Signer()).value();
  const Object every = FileOf(kName, {MessagingEntry(), key, host, kLedgerAccount});
  const Object key_and_account = FileOf(kName, {key, kLedgerAccount});
  const Object host_and_account = FileOf(kName, {host, kLedgerAccount});

  CardRelayHost other_peer = RelayHostFields();
  other_peer.peer_id = w.other.PeerId();
  // signed over the other PeerId, so only the PeerId check refuses it
  other_peer = SignCardRelayHost(kName, other_peer, w.host_signing.Signer()).value();
  const CardRelayHost unknown_binding =
      SignCardRelayHost(kName, RelayHostFields({"amp", "smtp"}), w.host_signing.Signer()).value();
  const CardLedgerKey ahead =
      SignCardLedgerKey(kName, LedgerKeyFields(kNowMs + kCardClockSkewMs + 1), w.alice.Signer()).value();

  CardMessaging another = MessagingEntry(false);
  another.account_card = w.other.AccountCardJson();
  CardMessaging many_hints = MessagingEntry(false);
  many_hints.reach.clear();
  many_hints.reach.push_back(CardReach{.device = "QmNotAPeerId"});
  for (uint8_t i = 0; i < 6; ++i) {
    many_hints.reach.push_back(CardReach{.device = DevicePeerId(i)});
  }
  many_hints.reach.push_back(CardReach{.relay = RelayAddress{.origin = "http://lab.local:8080", .relay_id = kRelayId}});
  many_hints.reach.push_back(CardReach{.relay = RelayAddress{.origin = "https://relay.example.org", .relay_id = {}}});

  Object future = FileOf(kName, {MessagingEntry(false)});
  {
    Array entries = *future.getArray("entries");
    entries.elements.push_back(ObjectValue(Parsed(R"({"type":"future-entry","x":1})")));
    future.set("entries", ArrayValue(std::move(entries.elements)));
  }
  Object version2 = FileOf(kName, {kLedgerAccount});
  version2.set("version", int64_t{2});
  Object operation = FileOf(kName, {kLedgerAccount});
  operation.set("format", "pp-ledger-operation");

  const CardLedgerKey unknown_role =
      SignCardLedgerKey(kName, CardLedgerKey{.role = "auditor", .public_key = w.alice.typed, .issued_at = kIssuedAt},
                        w.alice.Signer())
          .value();
  const CardRelayHost binding_twice =
      SignCardRelayHost(kName, RelayHostFields({"amp", "amp"}), w.host_signing.Signer()).value();

  Object nine = FileOf(kName, std::vector<CardEntry>(kMaxCardEntries, kLedgerAccount));
  {
    Array entries = *nine.getArray("entries");
    entries.elements.push_back(entries.elements.front());
    nine.set("entries", ArrayValue(std::move(entries.elements)));
  }
  Object version0 = FileOf(kName, {kLedgerAccount});
  version0.set("version", int64_t{0});
  Object spellings = FileOf(kName, {kLedgerAccount});
  spellings.set(
      "entries",
      ArrayValue({ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"pp-testnet-1","account":"01"})")),
                  ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"pp-testnet-1",)"
                                     R"("account":"18446744073709551616"})")),
                  ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"pp testnet","account":"1"})")),
                  ObjectValue(Parsed(R"({"type":"ledger-account","network_id":"pp-testnet-1",)"
                                     R"("account":"18446744073709551615"})"))}));

  // The ledger apps' key card as they wrote it: the raw key in hex, and their SHA-256 fingerprint (not read).
  Object key_card;
  key_card.set("format", "pp-ledger-apps-keycard");
  key_card.set("version", int64_t{1});
  key_card.set("name", "Kim");
  key_card.set("role", "admin");
  key_card.set("publicKey", BytesToHex(w.alice.pair.public_key));
  {
    const std::string sha = Sha256Hex(std::string_view(reinterpret_cast<const char*>(w.alice.pair.public_key.data()),
                                                       w.alice.pair.public_key.size()));
    key_card.set("fingerprint",
                 sha.substr(0, 4) + "-" + sha.substr(4, 4) + "-" + sha.substr(8, 4) + "-" + sha.substr(12, 4));
  }

  Object request;
  request.set("kind", "pp-relay-operator-request");
  request.set("version", int64_t{1});
  request.set("note", "A pp-node-plus relay's public keys, for its operators to certify (no secret in this file).");
  request.set("peer_id", w.host_transport.PeerId());
  request.set("transport_public_key_b64", Base64Encode(w.host_transport.typed));
  request.set("signing_public_key_b64", Base64Encode(w.host_signing.typed));
  request.set("bindings", ArrayValue({Value(std::string("amp"))}));

  const auto flip_signature = [](Object& entry) {
    ByteVector signature = Base64Decode(entry.getString("signature_b64").value()).value();
    signature.back() ^= 0x01;
    entry.set("signature_b64", Base64Encode(signature));
  };

  return {
      {.name = "every_entry",
       .description = "messaging with its account card, ledger-key (owner), relay-host (amp) and ledger-account",
       .verdict = "accepted",
       .file = every},
      {.name = "unknown_entry_type_kept",
       .description = "an entry type the reader does not know is skipped and kept on saving",
       .verdict = "accepted",
       .file = future},
      {.name = "version_2", .description = "version 2: update needed", .verdict = "update_needed", .file = version2},
      {.name = "another_format",
       .description = "format pp-ledger-operation: not a card, refused naming it",
       .verdict = "refused",
       .file = operation},
      {.name = "ledger_key_bad_signature",
       .description = "the ledger key's signature with its last byte flipped: the entry is dropped",
       .verdict = "accepted",
       .file = EditEntry(key_and_account, 0, flip_signature)},
      {.name = "ledger_key_name_changed",
       .description = "the card renamed after its ledger key signed: the entry is dropped",
       .verdict = "accepted",
       .file = WithName(key_and_account, "Mallory")},
      {.name = "ledger_key_fingerprint_differs",
       .description = "a written fingerprint that is not the key's: the entry is dropped",
       .verdict = "accepted",
       .file = EditEntry(key_and_account, 0, [](Object& e) { e.set("fingerprint", "0000-0000-0000-0000"); })},
      {.name = "ledger_key_issued_ahead",
       .description = "issued_at 5 minutes and 1 ms ahead of the reader's clock: the entry is dropped",
       .verdict = "accepted",
       .file = FileOf(kName, {ahead, kLedgerAccount})},
      {.name = "relay_host_peer_id_not_transport",
       .description = "a relay-host entry signed over a PeerId that is not its transport key's: dropped",
       .verdict = "accepted",
       .file = FileOf(kName, {other_peer, kLedgerAccount})},
      {.name = "relay_host_transport_swapped",
       .description = "the transport key and PeerId swapped for another key's after signing: dropped",
       .verdict = "accepted",
       .file = EditEntry(host_and_account, 0,
                         [&](Object& e) {
                           e.set("transport_public_key_b64", Base64Encode(w.other.typed));
                           e.set("peer_id", w.other.PeerId());
                         })},
      {.name = "relay_host_unknown_binding",
       .description = "bindings [\"amp\", \"smtp\"], signed: dropped",
       .verdict = "accepted",
       .file = FileOf(kName, {unknown_binding, kLedgerAccount})},
      {.name = "messaging_account_card_of_another",
       .description = "a messaging entry carrying another account's card: dropped",
       .verdict = "accepted",
       .file = FileOf(kName, {another, kLedgerAccount})},
      {.name = "messaging_hints_out_of_bounds",
       .description = "a device hint that is not a PeerId, 6 device hints, an http:// relay and a relay with no relay "
                      "id: 5 devices kept",
       .verdict = "accepted",
       .file = FileOf(kName, {many_hints})},
      {.name = "holds_a_secret",
       .description = "a seed_b64 field in an entry: the file is refused",
       .verdict = "refused",
       .file = EditEntry(FileOf(kName, {kLedgerAccount}), 0, [](Object& e) { e.set("seed_b64", "AAAA"); })},
      {.name = "relay_operator_request_v1",
       .description = "pp-relay-operator-request v1: one relay-host entry its host did not sign",
       .verdict = "accepted",
       .file = request},
      {.name = "ledger_key_unknown_role",
       .description = "a signed ledger-key of role auditor, which the reader does not know: skipped (kept on saving)",
       .verdict = "accepted",
       .file = FileOf(kName, {unknown_role, kLedgerAccount})},
      {.name = "ledger_apps_keycard_v1",
       .description = "pp-ledger-apps-keycard v1: one ledger-key entry its holder did not sign; its SHA-256 "
                      "fingerprint is not read",
       .verdict = "accepted",
       .file = key_card},
      {.name = "name_empty",
       .description = "a card with an empty name: refused",
       .verdict = "refused",
       .file = WithName(FileOf(kName, {kLedgerAccount}), "")},
      {.name = "name_65_code_points",
       .description = "a name of 65 code points (64 of them two-byte): refused",
       .verdict = "refused",
       .file = WithName(FileOf(kName, {kLedgerAccount}),
                        [] {
                          std::string name;
                          for (int i = 0; i < 65; ++i) {
                            name += "\xC3\xA9";
                          }
                          return name;
                        }())},
      {.name = "name_control_character",
       .description = "a name holding a line feed: refused",
       .verdict = "refused",
       .file = WithName(FileOf(kName, {kLedgerAccount}), "Alice\nChen")},
      {.name = "nine_entries", .description = "nine entries: refused", .verdict = "refused", .file = nine},
      {.name = "version_0", .description = "version 0: refused", .verdict = "refused", .file = version0},
      {.name = "ledger_account_spellings",
       .description = "account 01 (a leading zero), 2^64 (out of range) and network id \"pp testnet\" are dropped; "
                      "2^64 - 1 holds",
       .verdict = "accepted",
       .file = spellings},
      {.name = "relay_host_binding_twice",
       .description = "bindings [\"amp\", \"amp\"], signed: dropped",
       .verdict = "accepted",
       .file = FileOf(kName, {binding_twice, kLedgerAccount})},
  };
}

Object BuildFingerprints() {
  std::vector<Value> rows;
  for (const SeededKey* key : W().All()) {
    Object row;
    row.set("name", key->name);
    row.set("seed_hex", BytesToHex(ByteVector(pp::crypto::kMlDsa65SeedBytes, key->seed)));
    row.set("peer_id", key->PeerId());
    row.set("account_id", key->AccountId());
    row.set("fingerprint", KeyFingerprint(key->pair.public_key));
    rows.push_back(ObjectValue(std::move(row)));
  }
  Object out;
  out.set("keys", ArrayValue(std::move(rows)));
  return out;
}

Object BuildSigningBytes() {
  const CardLedgerKey key = LedgerKeyFields();
  Object ledger_key;
  ledger_key.set("name", kName);
  ledger_key.set("role", key.role);
  ledger_key.set("public_key_b64", Base64Encode(key.public_key));
  ledger_key.set("issued_at", key.issued_at);
  ledger_key.set("bytes_hex", BytesToHex(CardLedgerKeySignBytes(kName, key)));
  ledger_key.set("signature_b64", Base64Encode(SignCardLedgerKey(kName, key, W().alice.Signer()).value().signature));

  const CardRelayHost host = RelayHostFields({"amp", "https"});
  Object relay_host;
  relay_host.set("name", kName);
  relay_host.set("peer_id", host.peer_id);
  relay_host.set("transport_public_key_b64", Base64Encode(host.transport_key));
  relay_host.set("signing_public_key_b64", Base64Encode(host.signing_key));
  relay_host.set("bindings", ArrayValue({Value(std::string("amp")), Value(std::string("https"))}));
  relay_host.set("issued_at", host.issued_at);
  relay_host.set("bytes_hex", BytesToHex(CardRelayHostSignBytes(kName, host)));
  relay_host.set("signature_b64",
                 Base64Encode(SignCardRelayHost(kName, host, W().host_signing.Signer()).value().signature));

  Object out;
  out.set("ledger_key", ObjectValue(std::move(ledger_key)));
  out.set("relay_host", ObjectValue(std::move(relay_host)));
  return out;
}

Object CaseRow(const Case& c, const bool text) {
  Object row;
  row.set("name", c.name);
  row.set("description", c.description);
  if (text) {
    row.set("text", *c.text);
  } else {
    row.set("file", ObjectValue(*c.file));
  }
  Object outcome = Outcome(text ? *c.text : DumpJson(*c.file), text);
  for (const auto& [key, value] : outcome.entries()) {
    row.set(key, value);
  }
  return row;
}

Object BuildVectors() {
  Object vectors;
  vectors.set("about",
              "pp-card v1 (pp-specs contracts/sharing/CARD.md). Written by pp-cpp-core's people tests "
              "(PP_WRITE_CARD_VECTORS); signatures are hedged and compare out, the rest is exact. Keys are ML-DSA-65 "
              "from 32 bytes of the seed byte (pp-specs seeded_keygen_vectors.json), each account's ML-KEM-768 key "
              "from 64. A case's verdict is the reader's at now_ms; an entry's outcome is accepted, skipped (kept on "
              "saving) or unsigned (an earlier format's key, usable only after its fingerprint is compared); dropped "
              "entries are by their index as written. A text case's text holds no signature; its expected card is "
              "read from it.");
  vectors.set("now_ms", kNowMs);
  vectors.set("fingerprints", ObjectValue(BuildFingerprints()));
  vectors.set("signing_bytes", ObjectValue(BuildSigningBytes()));
  std::vector<Value> text_cases;
  for (const Case& c : TextCases()) {
    text_cases.push_back(ObjectValue(CaseRow(c, true)));
  }
  vectors.set("text_cases", ArrayValue(std::move(text_cases)));
  std::vector<Value> file_cases;
  for (const Case& c : FileCases()) {
    file_cases.push_back(ObjectValue(CaseRow(c, false)));
  }
  vectors.set("file_cases", ArrayValue(std::move(file_cases)));
  return vectors;
}

/** Each case reads as the contract says: its verdict, and every dropped entry is one the case means to drop. */
TEST(CardVectorsTest, EveryCaseReadsAsTheContractSays) {
  const std::map<std::string, std::vector<int64_t>> dropped = {
      {"text_ledger_key_not_carried", {0}},       {"ledger_key_bad_signature", {0}},
      {"ledger_key_name_changed", {0}},           {"ledger_key_fingerprint_differs", {0}},
      {"ledger_key_issued_ahead", {0}},           {"relay_host_peer_id_not_transport", {0}},
      {"relay_host_transport_swapped", {0}},      {"relay_host_unknown_binding", {0}},
      {"messaging_account_card_of_another", {0}}, {"text_unknown_entry_type", {0}},
      {"ledger_account_spellings", {0, 1, 2}},    {"relay_host_binding_twice", {0}}};
  const auto check = [&](const Case& c, const bool text) {
    const Object outcome = Outcome(text ? *c.text : DumpJson(*c.file), text);
    EXPECT_EQ(outcome.getString("verdict").value_or(""), c.verdict) << c.name;
    std::vector<int64_t> indexes;
    if (const Array* rows = outcome.getArray("dropped")) {
      for (const Value& row : rows->elements) {
        indexes.push_back(ObjectInt64(*asObject(row), "index").value_or(-1));
      }
    }
    const auto it = dropped.find(c.name);
    EXPECT_EQ(indexes, it == dropped.end() ? std::vector<int64_t>{} : it->second) << c.name;
  };
  for (const Case& c : TextCases()) {
    check(c, true);
  }
  for (const Case& c : FileCases()) {
    check(c, false);
  }
}

TEST(CardVectorsTest, TheHintsCaseKeepsFiveDevicesAndTheLocatorItsNickname) {
  for (const Case& c : FileCases()) {
    if (c.name == "messaging_hints_out_of_bounds") {
      const Object outcome = Outcome(DumpJson(*c.file), false);
      EXPECT_EQ(ObjectInt64(*asObject(outcome.getArray("entries")->elements.at(0)), "reach_kept"), 5);
    }
  }
  for (const Case& c : TextCases()) {
    if (c.name == "contact_locator_v1") {
      EXPECT_EQ(Outcome(*c.text, true).getString("card_name"), "alice");
    }
  }
}

TEST(CardVectorsTest, WriteAFreshFileWhenAsked) {
  if (!kFile.WriteRequested()) {
    GTEST_SKIP() << kFile.SkipReason();
  }
  ASSERT_TRUE(kFile.Write(BuildVectors()));
}

/** The committed signatures verify: the signing bytes' and every case's, read as the case says. */
void ExpectTheCommittedFileReadsAsItSays(const Object& file) {
  const Object* signing = file.getObject("signing_bytes");
  ASSERT_NE(signing, nullptr);
  for (const char* which : {"ledger_key", "relay_host"}) {
    const Object& row = *signing->getObject(which);
    const ByteVector bytes = HexToBytes(row.getString("bytes_hex").value()).value();
    const ByteVector key =
        Base64Decode(
            row.getString(std::string(which) == "ledger_key" ? "public_key_b64" : "signing_public_key_b64").value())
            .value();
    const ByteVector signature = Base64Decode(row.getString("signature_b64").value()).value();
    EXPECT_TRUE(VerifyTyped(ReadTypedBlob(pp::crypto::BlobKind::kSignaturePublicKey, key, "key"), bytes,
                            ReadTypedBlob(pp::crypto::BlobKind::kSignature, signature, "signature")))
        << which;
  }
  for (const char* cases : {"text_cases", "file_cases"}) {
    const bool text = std::string(cases) == "text_cases";
    for (const Value& item : file.getArray(cases)->elements) {
      const Object& row = *asObject(item);
      const std::string input = text ? row.getString("text").value() : DumpJson(*row.getObject("file"));
      const Object outcome = Outcome(input, text);
      for (const auto& [key, value] : outcome.entries()) {
        const auto committed = row.entries().tryGet(key);
        ASSERT_TRUE(committed.has_value()) << row.getString("name").value() << " " << key;
        EXPECT_TRUE(valueEqual(value, committed->get())) << row.getString("name").value() << " " << key;
      }
    }
  }
}

// Until pp-specs at the pinned tag has the file (it arrives with this format), the committed-file checks skip.
TEST(CardVectorsTest, TheCommittedFileIsWhatTheBuildersMakeAndReadsAsItSays) {
  if (!std::filesystem::exists(kFile.committed_path())) {
    GTEST_SKIP() << "not in pp-specs at its pinned tag yet: " << kFile.committed_path();
  }
  const Object file = kFile.Read();
  EXPECT_EQ(VectorFile::Text(WithoutKeys(file, kSigned)), VectorFile::Text(WithoutKeys(BuildVectors(), kSigned)))
      << kFile.RegenerateHint();
  ExpectTheCommittedFileReadsAsItSays(file);
}

} // namespace
} // namespace pp::core
