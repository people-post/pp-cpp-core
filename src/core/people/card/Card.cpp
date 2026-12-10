#include "core/people/card/Card.h"

#include "core/people/card/SharedFile.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/PeerIdForm.h"
#include "core/crypto/SignedBytes.h"
#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

#include "common/ValueJson.h"
#include "crypto/AlgId.h"
#include "crypto/PeerId.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <set>
#include <utility>

namespace pp::core {

namespace {

using pp::crypto::BlobKind;

constexpr std::array<std::string_view, 11> kLedgerKeyRoles = {
    "admin", "recovery", "reserve", "registrar", "fee", "recycle", "beacon", "miner", "producer", "owner", "operator"};
constexpr std::array<std::string_view, 2> kRelayHostBindings = {"amp", "https"};

// Frozen text and file formats (released apps write and read them): they keep their historical text (an app's
// former name, another app's name); never change them.
constexpr char kContactLocatorPrefix[] = "pp-browser-contact-v1:";
constexpr char kRelayOperatorRequestKind[] = "pp-relay-operator-request";
constexpr char kLedgerKeyCardFileFormat[] = "pp-ledger-apps-keycard";
constexpr size_t kFingerprintBytes = 8;
constexpr size_t kAccountIdBytes = 32;
constexpr char kAccountIdPrefix[] = "account:";
/** The text form's bound as base64url, unpadded: 1536 bytes are 2048 characters. */
constexpr size_t kMaxCardTextChars = (kMaxCardTextJsonBytes * 4 + 2) / 3;

bool IsBase64UrlChar(const char c) {
  return std::isalnum(static_cast<unsigned char>(c)) || c == '-' || c == '_';
}

/** The code points of `text` when it is valid UTF-8 with no control character (C0, DEL, C1); nullopt otherwise. */
std::optional<size_t> CleanCodePoints(const std::string_view text) {
  size_t count = 0;
  for (size_t i = 0; i < text.size();) {
    const auto lead = static_cast<unsigned char>(text[i]);
    size_t length = 0;
    uint32_t code = 0;
    if (lead < 0x80) {
      length = 1;
      code = lead;
    } else if ((lead & 0xE0) == 0xC0) {
      length = 2;
      code = lead & 0x1F;
    } else if ((lead & 0xF0) == 0xE0) {
      length = 3;
      code = lead & 0x0F;
    } else if ((lead & 0xF8) == 0xF0) {
      length = 4;
      code = lead & 0x07;
    } else {
      return std::nullopt;
    }
    if (i + length > text.size()) {
      return std::nullopt;
    }
    for (size_t k = 1; k < length; ++k) {
      const auto next = static_cast<unsigned char>(text[i + k]);
      if ((next & 0xC0) != 0x80) {
        return std::nullopt;
      }
      code = (code << 6) | (next & 0x3F);
    }
    constexpr std::array<uint32_t, 5> kSmallest = {0, 0, 0x80, 0x800, 0x10000};
    if (code < kSmallest[length] || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) {
      return std::nullopt; // overlong, out of range, or a surrogate
    }
    if (code < 0x20 || (code >= 0x7F && code <= 0x9F)) {
      return std::nullopt;
    }
    ++count;
    i += length;
  }
  return count;
}

std::string GroupedHex(std::span<const uint8_t> bytes) {
  const std::string hex = BytesToHex(ByteVector(bytes.begin(), bytes.end()));
  std::string out;
  for (size_t i = 0; i < hex.size(); i += 4) {
    if (!out.empty()) {
      out += '-';
    }
    out += hex.substr(i, 4);
  }
  return out;
}

Roe<void> CheckIssuedAt(const int64_t issued_at, const int64_t now_ms) {
  if (issued_at <= 0) {
    return Error("issued_at is not above 0");
  }
  if (issued_at > now_ms + kCardClockSkewMs) {
    return Error("issued_at is ahead of the clock");
  }
  return {};
}

Roe<void> VerifySigned(const ByteVector& signing_key, const ByteVector& signature, const ByteVector& bytes,
                       const char* what) {
  const TypedRead key = ReadTypedBlob(BlobKind::kSignaturePublicKey, signing_key, what);
  if (!key.ok()) {
    return key.ToError();
  }
  const TypedRead signed_with = ReadTypedBlob(BlobKind::kSignature, signature, "signature");
  if (!signed_with.ok()) {
    return signed_with.ToError();
  }
  if (!VerifyTyped(key, bytes, signed_with)) {
    return Error("the signature does not verify");
  }
  return {};
}

/** The relay host's request, before its signature: its PeerId and bindings. */
Roe<void> CheckRelayHostFields(const CardRelayHost& host) {
  const TypedRead transport = ReadTypedBlob(BlobKind::kSignaturePublicKey, host.transport_key, "transport key");
  if (!transport.ok()) {
    return transport.ToError();
  }
  auto peer_id = pp::crypto::PeerIdFromMlDsaPublicKey(transport.raw);
  if (!peer_id || *peer_id != host.peer_id) {
    return Error("peer_id is not the transport key's");
  }
  if (host.bindings.empty() || host.bindings.size() > kRelayHostBindings.size()) {
    return Error("the bindings are not 1 or 2");
  }
  std::set<std::string> seen;
  for (const std::string& binding : host.bindings) {
    if (std::find(kRelayHostBindings.begin(), kRelayHostBindings.end(), binding) == kRelayHostBindings.end()) {
      return Error("unknown binding " + binding);
    }
    if (!seen.insert(binding).second) {
      return Error("binding " + binding + " twice");
    }
  }
  return {};
}

Roe<ByteVector> RequiredB64(const Object& json, const char* key) {
  auto bytes = Base64Decode(json.getString(key).value_or(""));
  if (!bytes || bytes->empty()) {
    return Error(std::string("no ") + key);
  }
  return std::move(*bytes);
}

/** A written `fingerprint` must be the key's. */
Roe<void> CheckWrittenFingerprint(const Object& json, const ByteVector& typed_key) {
  const std::optional<std::string> written = json.getString("fingerprint");
  if (!written) {
    return {};
  }
  auto fingerprint = TypedKeyFingerprint(typed_key);
  if (!fingerprint) {
    return fingerprint.error();
  }
  if (*written != *fingerprint) {
    return Error("the fingerprint is not the key's");
  }
  return {};
}

// --- Entries from JSON: an entry, or why it is dropped --------------------------------------------------------------

Roe<CardEntry> LedgerKeyFromJson(const std::string& name, const Object& json, const int64_t now_ms) {
  CardLedgerKey key;
  key.role = json.getString("role").value_or("");
  if (key.role.empty()) {
    return Error("no role");
  }
  if (!IsKnownCardLedgerKeyRole(key.role)) {
    return CardEntry{CardOtherEntry{.json = json, .why = "a role this app does not know: " + key.role}};
  }
  auto public_key = RequiredB64(json, "public_key_b64");
  auto signature = RequiredB64(json, "signature_b64");
  const std::optional<int64_t> issued_at = ObjectInt64(json, "issued_at");
  if (!public_key || !signature || !issued_at) {
    return Error("missing public_key_b64, signature_b64 or issued_at");
  }
  key.public_key = std::move(*public_key);
  key.signature = std::move(*signature);
  key.issued_at = *issued_at;
  if (auto checked = VerifyCardLedgerKey(name, key, now_ms); !checked) {
    return checked.error();
  }
  if (auto fingerprint = CheckWrittenFingerprint(json, key.public_key); !fingerprint) {
    return fingerprint.error();
  }
  return CardEntry{std::move(key)};
}

Roe<CardRelayHost> RelayHostFieldsFromJson(const Object& json) {
  CardRelayHost host;
  host.peer_id = json.getString("peer_id").value_or("");
  auto transport = RequiredB64(json, "transport_public_key_b64");
  auto signing = RequiredB64(json, "signing_public_key_b64");
  if (host.peer_id.empty() || !transport || !signing) {
    return Error("missing peer_id, transport_public_key_b64 or signing_public_key_b64");
  }
  host.transport_key = std::move(*transport);
  host.signing_key = std::move(*signing);
  const Array* bindings = json.getArray("bindings");
  if (!bindings) {
    return Error("no bindings");
  }
  for (const Value& item : bindings->elements) {
    const std::optional<std::string> binding = asString(item);
    if (!binding) {
      return Error("a binding is not a string");
    }
    host.bindings.push_back(*binding);
  }
  return host;
}

Roe<CardEntry> RelayHostFromJson(const std::string& name, const Object& json, const int64_t now_ms) {
  auto host = RelayHostFieldsFromJson(json);
  if (!host) {
    return host.error();
  }
  auto signature = RequiredB64(json, "signature_b64");
  const std::optional<int64_t> issued_at = ObjectInt64(json, "issued_at");
  if (!signature || !issued_at) {
    return Error("missing signature_b64 or issued_at");
  }
  host->signature = std::move(*signature);
  host->issued_at = *issued_at;
  if (auto checked = VerifyCardRelayHost(name, *host, now_ms); !checked) {
    return checked.error();
  }
  if (auto fingerprint = CheckWrittenFingerprint(json, host->signing_key); !fingerprint) {
    return fingerprint.error();
  }
  return CardEntry{std::move(*host)};
}

std::optional<CardNodeRelay> NodeRelayHint(const Object& json) {
  CardNodeRelay relay;
  relay.peer_id = json.getString("peer_id").value_or("");
  const std::optional<RelayId> relay_id = RelayId::Parse(json.getString("relay_id").value_or(""));
  if (relay.peer_id.empty() || !relay_id) {
    return std::nullopt;
  }
  relay.relay_id = *relay_id;
  const std::string own_suffix = "/p2p/" + relay.peer_id;
  if (const Array* addrs = json.getArray("addrs")) {
    for (const Value& item : addrs->elements) {
      const std::optional<std::string> addr = asString(item);
      if (!addr || addr->empty() || addr->size() > kMaxCardNodeRelayAddrBytes ||
          relay.addrs.size() == kMaxCardNodeRelayAddrs) {
        continue;
      }
      const size_t p2p = addr->rfind("/p2p/");
      if (p2p != std::string::npos && addr->substr(p2p) != own_suffix) {
        continue; // names another PeerId
      }
      relay.addrs.push_back(*addr);
    }
  }
  return relay;
}

/** One hint within the card's bounds, or nullopt (dropped: the entry still holds). */
std::optional<CardReach> ReachHint(const Object& json) {
  if (json.size() != 1) {
    return std::nullopt;
  }
  if (const Object* relay = json.getObject("relay")) {
    const RelayAddress address{
        .origin = relay->getString("origin").value_or(""),
        .relay_id = RelayId::Parse(relay->getString("relay_id").value_or("")).value_or(RelayId{})};
    if (!IsCardRelayOrigin(address.origin) || address.relay_id.empty()) {
      return std::nullopt;
    }
    return CardReach{.relay = address};
  }
  if (const Object* node_relay = json.getObject("node_relay")) {
    std::optional<CardNodeRelay> relay = NodeRelayHint(*node_relay);
    if (!relay) {
      return std::nullopt;
    }
    return CardReach{.node_relay = std::move(*relay)};
  }
  const std::optional<std::string> device = json.getString("device");
  if (!device || !IsMlDsaPeerIdForm(*device)) {
    return std::nullopt;
  }
  return CardReach{.device = *device};
}

/** The hints within the bounds, in their order: past a kind's bound, or the total's, a hint is dropped. */
std::vector<CardReach> ReachHints(const Array* reach) {
  std::vector<CardReach> out;
  if (!reach) {
    return out;
  }
  size_t relays = 0;
  size_t node_relays = 0;
  size_t devices = 0;
  for (const Value& item : reach->elements) {
    const Object* json = asObject(item);
    std::optional<CardReach> hint = json ? ReachHint(*json) : std::nullopt;
    if (!hint || out.size() == kMaxCardReachHints) {
      continue;
    }
    size_t& count = hint->relay ? relays : (hint->node_relay ? node_relays : devices);
    const size_t bound =
        hint->relay ? kMaxCardRelayHints : (hint->node_relay ? kMaxCardNodeRelayHints : kMaxCardDeviceHints);
    if (count == bound) {
      continue;
    }
    ++count;
    out.push_back(std::move(*hint));
  }
  return out;
}

Roe<CardEntry> MessagingFromJson(const Object& json, const bool file_form, const CardAccountCardCheck& check,
                                 const int64_t now_ms) {
  CardMessaging messaging;
  messaging.account_id = json.getString("account_id").value_or("");
  if (!IsAccountIdForm(messaging.account_id)) {
    return Error("account_id is not an Account ID");
  }
  messaging.reach = ReachHints(json.getArray("reach"));
  if (file_form) {
    if (const Object* card = json.getObject("account_card")) {
      if (!check) {
        return CardEntry{CardOtherEntry{.json = json, .why = "an account card this app cannot check"}};
      }
      messaging.account_card = *card;
      if (auto checked = check(messaging, now_ms); !checked) {
        return checked.error();
      }
    } else if (json.contains("account_card")) {
      return Error("account_card is not an object");
    }
  }
  return CardEntry{std::move(messaging)};
}

bool IsNetworkId(const std::string_view id) {
  return !id.empty() && id.size() <= 64 && std::all_of(id.begin(), id.end(), [](const char c) {
    return std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-';
  });
}

/** A 64-bit unsigned integer in decimal, one spelling: no sign, no leading zero. */
std::optional<uint64_t> DecimalU64(const std::string_view text) {
  if (text.empty() || text.size() > 20 || (text.size() > 1 && text.front() == '0') ||
      !std::all_of(text.begin(), text.end(), [](const char c) { return c >= '0' && c <= '9'; })) {
    return std::nullopt;
  }
  uint64_t value = 0;
  for (const char c : text) {
    const auto digit = static_cast<uint64_t>(c - '0');
    if (value > (UINT64_MAX - digit) / 10) {
      return std::nullopt;
    }
    value = value * 10 + digit;
  }
  return value;
}

Roe<CardEntry> LedgerAccountFromJson(const Object& json) {
  CardLedgerAccount account;
  account.network_id = json.getString("network_id").value_or("");
  if (!IsNetworkId(account.network_id)) {
    return Error("network_id is not a network's id");
  }
  const std::optional<uint64_t> number = DecimalU64(json.getString("account").value_or(""));
  if (!number) {
    return Error("account is not a 64-bit unsigned integer in decimal");
  }
  account.account = *number;
  return CardEntry{std::move(account)};
}

Roe<CardEntry> EntryFromJson(const std::string& name, const std::string& type, const Object& json, const bool file_form,
                             const int64_t now_ms, const CardAccountCardCheck& check) {
  if (type == kCardEntryMessaging) {
    return MessagingFromJson(json, file_form, check, now_ms);
  }
  if (type == kCardEntryLedgerAccount) {
    return LedgerAccountFromJson(json);
  }
  if (!file_form) {
    return Error("the text form does not carry it");
  }
  if (type == kCardEntryLedgerKey) {
    return LedgerKeyFromJson(name, json, now_ms);
  }
  if (type == kCardEntryRelayHost) {
    return RelayHostFromJson(name, json, now_ms);
  }
  return CardEntry{CardOtherEntry{.json = json, .why = "an entry type this app does not know: " + type}};
}

/** The card object (either form, `format` and `version` already read): its name and each entry checked. */
Roe<CardRead> CardFromJson(const Object& json, const bool file_form, const int64_t now_ms,
                           const CardAccountCardCheck& check) {
  CardRead read;
  read.card.name = json.getString("name").value_or("");
  if (!IsCardName(read.card.name)) {
    return Error("the card's name is not 1 to 64 characters");
  }
  const Array* entries = json.getArray("entries");
  if (!entries || entries->elements.empty() || entries->elements.size() > kMaxCardEntries) {
    return Error("the card has not 1 to 8 entries");
  }
  for (size_t i = 0; i < entries->elements.size(); ++i) {
    const Object* entry = asObject(entries->elements[i]);
    const std::string type = entry ? entry->getString("type").value_or("") : std::string();
    if (type.empty()) {
      read.dropped.push_back({.index = i, .type = type, .why = "not an entry with a type"});
      continue;
    }
    auto parsed = EntryFromJson(read.card.name, type, *entry, file_form, now_ms, check);
    if (!parsed) {
      read.dropped.push_back({.index = i, .type = type, .why = parsed.error().message});
      continue;
    }
    read.card.entries.push_back(std::move(*parsed));
  }
  if (read.card.entries.empty()) {
    return Error("no entry of the card checks out: " + DescribeCardDropped(read.dropped));
  }
  return read;
}

// --- Earlier formats ------------------------------------------------------------------------------------------------

/** `pp-browser-contact-v1:` (a contact locator): one `messaging` entry; a locator without a nickname has no name. */
Roe<CardRead> CardFromContactLocator(const Object& json) {
  const std::string nickname = json.getString("nickname").value_or("");
  CardMessaging messaging;
  messaging.account_id = json.getString("account_id").value_or("");
  if (!IsAccountIdForm(messaging.account_id)) {
    return Error("the contact locator names no account");
  }
  Array reach;
  if (const Object* relay = json.getObject("relay")) {
    Object hint;
    hint.set("relay", *relay);
    reach.elements.push_back(ObjectValue(std::move(hint)));
  }
  if (const Array* devices = json.getArray("devices")) {
    for (const Value& device : devices->elements) {
      if (const std::optional<std::string> peer_id = asString(device)) {
        Object hint;
        hint.set("device", *peer_id);
        reach.elements.push_back(ObjectValue(std::move(hint)));
      }
    }
  }
  messaging.reach = ReachHints(&reach);
  CardRead read;
  read.card.name = IsCardName(nickname) ? nickname : std::string();
  read.card.entries.emplace_back(std::move(messaging));
  return read;
}

/** `pp-relay-operator-request` v1 (OPERATOR_FILES.md): one `relay-host` entry its host did not sign; no name. */
Roe<CardRead> CardFromOperatorRequest(const Object& json) {
  if (ObjectInt64(json, "version") != 1) {
    return Error(std::string(kRelayOperatorRequestKind) + ": a version this app does not read");
  }
  auto host = RelayHostFieldsFromJson(json);
  if (!host) {
    return Error(std::string(kRelayOperatorRequestKind) + ": " + host.error().message);
  }
  if (auto checked = CheckRelayHostFields(*host); !checked) {
    return Error(std::string(kRelayOperatorRequestKind) + ": " + checked.error().message);
  }
  CardRead read;
  read.card.entries.emplace_back(std::move(*host));
  return read;
}

/** `pp-ledger-apps-keycard` v1: one `ledger-key` entry its holder did not sign (its hex key, raw ML-DSA-65). */
Roe<CardRead> CardFromLedgerAppsKeyCard(const Object& json) {
  if (ObjectInt64(json, "version") != 1) {
    return Error(std::string(kLedgerKeyCardFileFormat) + ": a version this app does not read");
  }
  CardLedgerKey key;
  key.role = json.getString("role").value_or("");
  auto raw = HexToBytes(json.getString("publicKey").value_or(""));
  if (!raw || raw->size() != kMlDsa65PublicKeyBytes || !IsKnownCardLedgerKeyRole(key.role)) {
    return Error(std::string(kLedgerKeyCardFileFormat) + ": the key card is damaged");
  }
  auto typed = TypedSigningPublicKey(*raw);
  if (!typed) {
    return typed.error();
  }
  key.public_key = std::move(*typed);
  CardRead read;
  read.card.name = json.getString("name").value_or("");
  if (!IsCardName(read.card.name)) {
    return Error(std::string(kLedgerKeyCardFileFormat) + ": the card's name is not 1 to 64 characters");
  }
  read.card.entries.emplace_back(std::move(key));
  return read;
}

// --- Entries to JSON ------------------------------------------------------------------------------------------------

Value ReachToJson(const CardReach& reach) {
  Object hint;
  if (reach.relay) {
    Object relay;
    relay.set("origin", reach.relay->origin);
    relay.set("relay_id", reach.relay->relay_id.ToString());
    hint.set("relay", ObjectValue(std::move(relay)));
  } else if (reach.node_relay) {
    Object relay;
    relay.set("peer_id", reach.node_relay->peer_id);
    relay.set("relay_id", reach.node_relay->relay_id.ToString());
    if (!reach.node_relay->addrs.empty()) {
      std::vector<Value> addrs(reach.node_relay->addrs.begin(), reach.node_relay->addrs.end());
      relay.set("addrs", ArrayValue(std::move(addrs)));
    }
    hint.set("node_relay", ObjectValue(std::move(relay)));
  } else if (reach.device) {
    hint.set("device", *reach.device);
  }
  return ObjectValue(std::move(hint));
}

Object MessagingToJson(const CardMessaging& messaging, const bool with_account_card) {
  Object json;
  json.set("type", kCardEntryMessaging);
  json.set("account_id", messaging.account_id);
  if (!messaging.reach.empty()) {
    std::vector<Value> reach;
    for (const CardReach& hint : messaging.reach) {
      reach.push_back(ReachToJson(hint));
    }
    json.set("reach", ArrayValue(std::move(reach)));
  }
  if (with_account_card && messaging.account_card) {
    json.set("account_card", *messaging.account_card);
  }
  return json;
}

Roe<Object> LedgerKeyToJson(const CardLedgerKey& key) {
  if (!key.SignedByHolder()) {
    return Error("a ledger key its holder did not sign is never written as a card");
  }
  auto fingerprint = TypedKeyFingerprint(key.public_key);
  if (!fingerprint) {
    return fingerprint.error();
  }
  Object json;
  json.set("type", kCardEntryLedgerKey);
  json.set("role", key.role);
  json.set("public_key_b64", Base64Encode(key.public_key));
  json.set("issued_at", key.issued_at);
  json.set("signature_b64", Base64Encode(key.signature));
  json.set("fingerprint", *fingerprint);
  return json;
}

Roe<Object> RelayHostToJson(const CardRelayHost& host) {
  if (!host.SignedByHolder()) {
    return Error("a relay host's request its host did not sign is never written as a card");
  }
  auto fingerprint = TypedKeyFingerprint(host.signing_key);
  if (!fingerprint) {
    return fingerprint.error();
  }
  Object json;
  json.set("type", kCardEntryRelayHost);
  json.set("peer_id", host.peer_id);
  json.set("transport_public_key_b64", Base64Encode(host.transport_key));
  json.set("signing_public_key_b64", Base64Encode(host.signing_key));
  std::vector<Value> bindings(host.bindings.begin(), host.bindings.end());
  json.set("bindings", ArrayValue(std::move(bindings)));
  json.set("issued_at", host.issued_at);
  json.set("signature_b64", Base64Encode(host.signature));
  json.set("fingerprint", *fingerprint);
  return json;
}

Object LedgerAccountToJson(const CardLedgerAccount& account) {
  Object json;
  json.set("type", kCardEntryLedgerAccount);
  json.set("network_id", account.network_id);
  json.set("account", std::to_string(account.account));
  return json;
}

/** A signed entry's signature is over `name`: a card renamed after its keys signed is refused, not written to be dropped. */
Roe<void> CheckSignedUnder(const std::string_view name, const CardEntry& entry) {
  if (const auto* key = std::get_if<CardLedgerKey>(&entry); key && key->SignedByHolder()) {
    if (!VerifySigned(key->public_key, key->signature, CardLedgerKeySignBytes(name, *key), "ledger key")) {
      return Error("a ledger-key entry is not signed under the name \"" + std::string(name) + "\": sign it again");
    }
  }
  if (const auto* host = std::get_if<CardRelayHost>(&entry); host && host->SignedByHolder()) {
    if (!VerifySigned(host->signing_key, host->signature, CardRelayHostSignBytes(name, *host), "signing key")) {
      return Error("a relay-host entry is not signed under the name \"" + std::string(name) + "\": sign it again");
    }
  }
  return {};
}

Roe<Object> EntryToJson(const CardEntry& entry) {
  if (const auto* messaging = std::get_if<CardMessaging>(&entry)) {
    return MessagingToJson(*messaging, true);
  }
  if (const auto* key = std::get_if<CardLedgerKey>(&entry)) {
    return LedgerKeyToJson(*key);
  }
  if (const auto* host = std::get_if<CardRelayHost>(&entry)) {
    return RelayHostToJson(*host);
  }
  if (const auto* account = std::get_if<CardLedgerAccount>(&entry)) {
    return LedgerAccountToJson(*account);
  }
  return std::get<CardOtherEntry>(entry).json;
}

} // namespace

std::string DescribeCardDropped(const std::vector<CardDropped>& dropped) {
  std::string out;
  for (const CardDropped& d : dropped) {
    if (!out.empty()) {
      out += "; ";
    }
    out +=
        "entry " + std::to_string(d.index + 1) + (d.type.empty() ? std::string() : " (" + d.type + ")") + ": " + d.why;
  }
  return out;
}

std::string CardEntryType(const CardEntry& entry) {
  if (std::holds_alternative<CardMessaging>(entry)) {
    return kCardEntryMessaging;
  }
  if (std::holds_alternative<CardLedgerKey>(entry)) {
    return kCardEntryLedgerKey;
  }
  if (std::holds_alternative<CardRelayHost>(entry)) {
    return kCardEntryRelayHost;
  }
  if (std::holds_alternative<CardLedgerAccount>(entry)) {
    return kCardEntryLedgerAccount;
  }
  return std::get<CardOtherEntry>(entry).json.getString("type").value_or("");
}

bool IsKnownCardLedgerKeyRole(const std::string_view role) {
  return std::find(kLedgerKeyRoles.begin(), kLedgerKeyRoles.end(), role) != kLedgerKeyRoles.end();
}

bool IsCardName(const std::string_view name) {
  const std::optional<size_t> code_points = CleanCodePoints(name);
  return code_points && *code_points >= 1 && *code_points <= kMaxCardNameCodePoints;
}

std::string KeyFingerprint(const std::span<const uint8_t> raw_public_key) {
  const ByteVector hash = Blake2b256(ByteVector(raw_public_key.begin(), raw_public_key.end()));
  return GroupedHex(std::span<const uint8_t>(hash).first(kFingerprintBytes));
}

Roe<std::string> TypedKeyFingerprint(const std::span<const uint8_t> typed_public_key) {
  const TypedRead key = ReadTypedBlob(BlobKind::kSignaturePublicKey, typed_public_key, "key");
  if (!key.ok()) {
    return key.ToError();
  }
  return KeyFingerprint(key.raw);
}

bool IsAccountIdForm(const std::string_view account_id) {
  if (!account_id.starts_with(kAccountIdPrefix)) {
    return false;
  }
  const std::string encoded(account_id.substr(sizeof(kAccountIdPrefix) - 1));
  auto raw = Base64UrlDecode(encoded);
  return raw && raw->size() == kAccountIdBytes && Base64UrlEncode(*raw) == encoded;
}

Roe<std::string> AccountIdFingerprint(const std::string_view account_id) {
  if (!IsAccountIdForm(account_id)) {
    return Error("not an Account ID");
  }
  const ByteVector raw = Base64UrlDecode(std::string(account_id.substr(sizeof(kAccountIdPrefix) - 1))).value();
  return GroupedHex(std::span<const uint8_t>(raw).first(kFingerprintBytes));
}

ByteVector CardLedgerKeySignBytes(const std::string_view name, const CardLedgerKey& key) {
  return SignedBytesWriter(kCardLedgerKeyDomain, kCardSignedBytesVersion)
      .Utf8(name)
      .Utf8(key.role)
      .Typed(key.public_key)
      .I64(key.issued_at)
      .FinishWithoutExt();
}

ByteVector CardRelayHostSignBytes(const std::string_view name, const CardRelayHost& host) {
  SignedBytesWriter out(kCardRelayHostDomain, kCardSignedBytesVersion);
  out.Utf8(name).Utf8(host.peer_id).Typed(host.transport_key).Typed(host.signing_key).U64(host.bindings.size());
  for (const std::string& binding : host.bindings) {
    out.Utf8(binding);
  }
  return out.I64(host.issued_at).FinishWithoutExt();
}

Roe<CardLedgerKey> SignCardLedgerKey(const std::string_view name, CardLedgerKey key, const CardSignFn& sign) {
  auto raw = sign(CardLedgerKeySignBytes(name, key));
  if (!raw) {
    return raw.error();
  }
  auto typed = TypedSignature(*raw);
  if (!typed) {
    return typed.error();
  }
  key.signature = std::move(*typed);
  return key;
}

Roe<CardRelayHost> SignCardRelayHost(const std::string_view name, CardRelayHost host, const CardSignFn& sign) {
  auto raw = sign(CardRelayHostSignBytes(name, host));
  if (!raw) {
    return raw.error();
  }
  auto typed = TypedSignature(*raw);
  if (!typed) {
    return typed.error();
  }
  host.signature = std::move(*typed);
  return host;
}

Roe<void> VerifyCardLedgerKey(const std::string_view name, const CardLedgerKey& key, const int64_t now_ms) {
  if (auto issued = CheckIssuedAt(key.issued_at, now_ms); !issued) {
    return issued.error();
  }
  return VerifySigned(key.public_key, key.signature, CardLedgerKeySignBytes(name, key), "ledger key");
}

Roe<void> VerifyCardRelayHost(const std::string_view name, const CardRelayHost& host, const int64_t now_ms) {
  if (auto fields = CheckRelayHostFields(host); !fields) {
    return fields.error();
  }
  if (auto issued = CheckIssuedAt(host.issued_at, now_ms); !issued) {
    return issued.error();
  }
  return VerifySigned(host.signing_key, host.signature, CardRelayHostSignBytes(name, host), "signing key");
}

Roe<std::string> CardFileJson(const Card& card) {
  if (!IsCardName(card.name)) {
    return Error("the card's name is not 1 to 64 characters");
  }
  if (card.entries.empty() || card.entries.size() > kMaxCardEntries) {
    return Error("a card has 1 to 8 entries");
  }
  Object json;
  json.set("format", kCardFormat);
  json.set("version", kCardVersion);
  json.set("name", card.name);
  std::vector<Value> entries;
  for (const CardEntry& entry : card.entries) {
    if (auto signed_under = CheckSignedUnder(card.name, entry); !signed_under) {
      return signed_under.error();
    }
    auto written = EntryToJson(entry);
    if (!written) {
      return written.error();
    }
    entries.push_back(ObjectValue(std::move(*written)));
  }
  json.set("entries", ArrayValue(std::move(entries)));
  std::string text = DumpJson(json, 2) + "\n";
  if (text.size() > kMaxCardFileBytes) {
    return Error("the card file is over 128 KiB");
  }
  return text;
}

Roe<std::string> CardText(const Card& card) {
  if (!IsCardName(card.name)) {
    return Error("the card's name is not 1 to 64 characters");
  }
  std::vector<Value> entries;
  for (const CardEntry& entry : card.entries) {
    if (const auto* messaging = std::get_if<CardMessaging>(&entry)) {
      entries.push_back(ObjectValue(MessagingToJson(*messaging, false)));
    } else if (const auto* account = std::get_if<CardLedgerAccount>(&entry)) {
      entries.push_back(ObjectValue(LedgerAccountToJson(*account)));
    }
  }
  if (entries.empty() || entries.size() > kMaxCardEntries) {
    return Error("the text form carries 1 to 8 messaging or ledger-account entries");
  }
  Object json;
  json.set("name", card.name);
  json.set("entries", ArrayValue(std::move(entries)));
  const std::string text = DumpJson(json);
  if (text.size() > kMaxCardTextJsonBytes) {
    return Error("the card is over 1536 bytes for the text form");
  }
  return std::string(kCardTextPrefix) + Base64UrlEncode(ByteVector(text.begin(), text.end()));
}

Roe<CardRead> ReadCardFile(const std::string_view text, const int64_t now_ms,
                           const CardAccountCardCheck& check_account_card) {
  auto envelope = ReadSharedFile(text, kMaxCardFileBytes);
  if (!envelope) {
    return envelope.error();
  }
  if (envelope->format == kRelayOperatorRequestKind) {
    return CardFromOperatorRequest(envelope->json);
  }
  if (envelope->format == kLedgerKeyCardFileFormat) {
    return CardFromLedgerAppsKeyCard(envelope->json);
  }
  if (envelope->format != kCardFormat) {
    return Error("not a card: " + envelope->format);
  }
  if (envelope->version > kCardVersion) {
    return AppError::NewerFormat(std::string(kCardFormat) + " version " + std::to_string(envelope->version));
  }
  if (envelope->version < kCardVersion) {
    return Error(std::string(kCardFormat) + ": bad version " + std::to_string(envelope->version));
  }
  return CardFromJson(envelope->json, true, now_ms, check_account_card);
}

Roe<CardRead> FindCardText(const std::string_view text) {
  std::string_view prefix = kCardTextPrefix;
  size_t at = text.find(prefix);
  if (at == std::string_view::npos) {
    prefix = kContactLocatorPrefix;
    at = text.find(prefix);
  }
  if (at == std::string_view::npos) {
    return Error("no card");
  }
  size_t end = at + prefix.size();
  while (end < text.size() && IsBase64UrlChar(text[end])) {
    ++end;
  }
  if (end - at - prefix.size() > kMaxCardTextChars) {
    return Error("the card is over 1536 bytes");
  }
  auto bytes = Base64UrlDecode(std::string(text.substr(at + prefix.size(), end - at - prefix.size())));
  if (!bytes) {
    return Error("the card does not decode");
  }
  if (bytes->size() > kMaxCardTextJsonBytes) {
    return Error("the card is over 1536 bytes");
  }
  std::optional<Object> json = TryParseObject(std::string(bytes->begin(), bytes->end()));
  if (!json) {
    return Error("the card is not a JSON object");
  }
  if (prefix == kContactLocatorPrefix) {
    return CardFromContactLocator(*json);
  }
  return CardFromJson(*json, false, 0, {});
}

} // namespace pp::core
