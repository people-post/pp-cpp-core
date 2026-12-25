#include "core/directory/DirectoryCodecs.h"

#include "common/ExtArea.h"
#include "common/ValueJson.h"
#include "crypto/AlgId.h"
#include "crypto/SodiumUtil.h"

#include <algorithm>
#include <span>

namespace pp::core {

using pp::common::Array;
using pp::common::ArrayValue;
using pp::common::asObject;
using pp::common::Object;
using pp::common::ObjectValue;
using pp::common::Value;

std::string ContactIdKindToString(const ContactIdKind kind) {
  switch (kind) {
    case ContactIdKind::Account:
      return "account";
    case ContactIdKind::PeerId:
      return "peer_id";
    case ContactIdKind::Blockchain:
      return "blockchain";
    case ContactIdKind::Custom:
      return "custom";
  }
  return "account";
}

ContactIdKind ContactIdKindFromString(const std::string& value) {
  if (value == "account") {
    return ContactIdKind::Account;
  }
  if (value == "peer_id") {
    return ContactIdKind::PeerId;
  }
  if (value == "blockchain") {
    return ContactIdKind::Blockchain;
  }
  if (value == "custom") {
    return ContactIdKind::Custom;
  }
  // An unknown kind stays unknown; the retired `relay_user` included.
  return ContactIdKind::Custom;
}

void AppendContactIdsFromJson(const Object& json, std::vector<ContactId>& ids) {
  const Array* arr = json.getArray("ids");
  if (!arr) {
    return;
  }
  for (const Value& item_value : arr->elements) {
    const Object* item = asObject(item_value);
    if (!item) {
      continue;
    }
    ContactId id;
    if (auto kind = item->getString("kind")) {
      id.kind = ContactIdKindFromString(*kind);
    }
    if (auto value = item->getString("value")) {
      id.value = *value;
    }
    if (auto primary = item->getIf<bool>("primary")) {
      id.primary = *primary;
    }
    if (!id.value.empty()) {
      ids.push_back(std::move(id));
    }
  }
}

Value ContactIdsToJson(const std::vector<ContactId>& ids) {
  std::vector<Value> out;
  out.reserve(ids.size());
  for (const ContactId& id : ids) {
    Object row;
    row.set("kind", ContactIdKindToString(id.kind));
    row.set("value", id.value);
    row.set("primary", id.primary);
    out.push_back(ObjectValue(std::move(row)));
  }
  return ArrayValue(std::move(out));
}

Value MultiaddrsToJson(const std::vector<std::string>& multiaddrs) {
  std::vector<Value> out;
  out.reserve(multiaddrs.size());
  for (const std::string& ma : multiaddrs) {
    out.push_back(Value(ma));
  }
  return ArrayValue(std::move(out));
}

void ParseMultiaddrsArray(const Array& arr, std::vector<std::string>& multiaddrs) {
  for (const Value& item : arr.elements) {
    if (auto s = asString(item)) {
      multiaddrs.push_back(*s);
    }
  }
}

Value DirectoryEndpointsToJson(const std::vector<DirectoryDevice>& endpoints) {
  std::vector<Value> out;
  out.reserve(endpoints.size());
  for (const DirectoryDevice& endpoint : endpoints) {
    Object row;
    row.set("peer_id", endpoint.peer_id);
    row.set("multiaddrs", MultiaddrsToJson(endpoint.multiaddrs));
    row.set("updated_at", endpoint.updated_at);
    if (!endpoint.relays.empty()) {
      row.set("relays", MultiaddrsToJson(endpoint.relays));
    }
    out.push_back(ObjectValue(std::move(row)));
  }
  return ArrayValue(std::move(out));
}

bool IsDeviceRelayName(std::string_view name) {
  if (name.empty() || name.size() > kMaxDeviceRelayBytes) {
    return false;
  }
  return std::all_of(name.begin(), name.end(), [](const char c) {
    return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
  });
}

void ParseDirectoryEndpointsArray(const Array& arr, std::vector<DirectoryDevice>& endpoints) {
  for (const Value& item_value : arr.elements) {
    const Object* item = asObject(item_value);
    if (!item) {
      continue;
    }
    DirectoryDevice endpoint;
    if (auto peer_id = item->getString("peer_id")) {
      endpoint.peer_id = *peer_id;
    }
    if (const Array* multiaddrs = item->getArray("multiaddrs")) {
      ParseMultiaddrsArray(*multiaddrs, endpoint.multiaddrs);
    }
    if (auto updated = item->getIf<int64_t>("updated_at")) {
      endpoint.updated_at = *updated;
    }
    if (const Array* relays = item->getArray("relays")) {
      for (const Value& relay_value : relays->elements) {
        if (endpoint.relays.size() == kMaxDeviceRelays) {
          break;
        }
        auto relay = asString(relay_value);
        if (relay && IsDeviceRelayName(*relay)) {
          endpoint.relays.push_back(*relay);
        }
      }
    }
    if (!endpoint.peer_id.empty()) {
      endpoints.push_back(std::move(endpoint));
    }
  }
}

std::optional<ProfileIconRef> ProfileIconRefFromJson(const Object& json) {
  ProfileIconRef icon;
  if (auto url = json.getString("url")) {
    icon.url = *url;
  }
  if (auto blob_id = json.getString("blob_id")) {
    icon.blob_id = *blob_id;
  }
  if (auto kind = json.getString("kind")) {
    icon.kind = *kind;
  }
  if (icon.empty()) {
    return std::nullopt;
  }
  return icon;
}

Object ProfileIconRefToJson(const ProfileIconRef& icon) {
  Object out;
  if (!icon.url.empty()) {
    out.set("url", icon.url);
  }
  if (!icon.blob_id.empty()) {
    out.set("blob_id", icon.blob_id);
  }
  if (!icon.kind.empty()) {
    out.set("kind", icon.kind);
  }
  return out;
}

namespace {

bool HasAccountId(const std::vector<ContactId>& ids, const std::string& account_id) {
  for (const ContactId& id : ids) {
    if (id.kind == ContactIdKind::Account && id.value == account_id) {
      return true;
    }
  }
  return false;
}

} // namespace

namespace {

/** The KEM binding blob's version (core/crypto/KemKeyBinding.h): its first byte. */
constexpr uint8_t kRowKemBindingVersion = 2;

enum class KeyShape : uint8_t { Ok, UpdateNeeded, Dropped };

KeyShape TypedShape(const pp::crypto::BlobKind kind, const std::span<const uint8_t> bytes) {
  auto blob = pp::crypto::DecodeTypedBlob(kind, bytes);
  if (blob) {
    return KeyShape::Ok;
  }
  return pp::crypto::IsUnknownAlgorithm(blob.error()) ? KeyShape::UpdateNeeded : KeyShape::Dropped;
}

std::optional<std::vector<uint8_t>> DecodeKeyB64(const std::string& b64) {
  if (b64.empty()) {
    return std::nullopt;
  }
  auto bytes = pp::crypto::Base64Decode(b64);
  if (!bytes || bytes->empty()) {
    return std::nullopt;
  }
  return std::move(*bytes);
}

KeyShape SigningKeyShape(const std::string& b64) {
  auto bytes = DecodeKeyB64(b64);
  return bytes ? TypedShape(pp::crypto::BlobKind::kSignaturePublicKey, *bytes) : KeyShape::Dropped;
}

KeyShape KemKeyShape(const std::string& b64) {
  auto bytes = DecodeKeyB64(b64);
  return bytes ? TypedShape(pp::crypto::BlobKind::kKemPublicKey, *bytes) : KeyShape::Dropped;
}

/** `u8 2 ‖ ext area ‖ LenBytes signature (typed)`, nothing after it; a version below 2 is dropped as older. */
KeyShape KemBindingShape(const std::string& b64) {
  auto bytes = DecodeKeyB64(b64);
  if (!bytes) {
    return KeyShape::Dropped;
  }
  const uint8_t version = (*bytes)[0];
  if (version != kRowKemBindingVersion) {
    return version > kRowKemBindingVersion ? KeyShape::UpdateNeeded : KeyShape::Dropped;
  }
  size_t offset = 1;
  if (!pp::ExtArea::DecodeAt(*bytes, &offset) || bytes->size() - offset < 8) {
    return KeyShape::Dropped;
  }
  uint64_t length = 0;
  for (size_t i = 0; i < 8; ++i) {
    length = (length << 8) | (*bytes)[offset + i];
  }
  offset += 8;
  if (length != bytes->size() - offset) {
    return KeyShape::Dropped;
  }
  return TypedShape(pp::crypto::BlobKind::kSignature, std::span<const uint8_t>(*bytes).subspan(offset));
}

std::optional<std::string> ReadKeyField(const Object& row, const char* field, KeyShape (*shape_of)(const std::string&),
                                        bool& update_needed) {
  std::optional<std::string> value = row.getString(field);
  if (!value) {
    return std::nullopt;
  }
  switch (shape_of(*value)) {
    case KeyShape::Ok:
      return value;
    case KeyShape::UpdateNeeded:
      update_needed = true;
      return value;
    case KeyShape::Dropped:
      return std::nullopt;
  }
  return std::nullopt;
}

} // namespace

DirectoryRowKeyFields ReadDirectoryRowKeys(const Object& row) {
  DirectoryRowKeyFields keys;
  keys.signing_public_key_b64 = ReadKeyField(row, "signing_public_key_b64", SigningKeyShape, keys.keys_update_needed);
  keys.kem_public_key_b64 = ReadKeyField(row, "kem_public_key_b64", KemKeyShape, keys.keys_update_needed);
  keys.kem_binding_b64 = ReadKeyField(row, "kem_binding_b64", KemBindingShape, keys.keys_update_needed);
  return keys;
}

Object DirectoryHitToJson(const DirectoryHit& hit) {
  Object out;
  out.set("hit_id", hit.hit_id);
  out.set("display_name", hit.display_name);
  out.set("nickname", hit.nickname);
  out.set("ids", ContactIdsToJson(hit.ids));
  out.set("endpoints", DirectoryEndpointsToJson(hit.endpoints));
  out.set("initiation_floor", hit.initiation_floor);
  if (hit.account_id && !hit.account_id->empty()) {
    out.set("account_id", *hit.account_id);
  }
  if (hit.signing_public_key_b64 && !hit.signing_public_key_b64->empty()) {
    out.set("signing_public_key_b64", *hit.signing_public_key_b64);
  }
  if (hit.kem_public_key_b64 && !hit.kem_public_key_b64->empty()) {
    out.set("kem_public_key_b64", *hit.kem_public_key_b64);
  }
  if (hit.kem_binding_b64 && !hit.kem_binding_b64->empty()) {
    out.set("kem_binding_b64", *hit.kem_binding_b64);
  }
  if (hit.icon && !hit.icon->empty()) {
    out.set("icon", ProfileIconRefToJson(*hit.icon));
  }
  return out;
}

DirectoryHit DirectoryHitFromJson(const Object& json) {
  DirectoryHit hit;
  if (auto hit_id = json.getString("hit_id")) {
    hit.hit_id = *hit_id;
  }
  if (auto display_name = json.getString("display_name")) {
    hit.display_name = *display_name;
  }
  if (auto nickname = json.getString("nickname")) {
    hit.nickname = *nickname;
  }
  AppendContactIdsFromJson(json, hit.ids);
  if (auto account_id = json.getString("account_id")) {
    if (!account_id->empty()) {
      hit.account_id = *account_id;
      if (!HasAccountId(hit.ids, *account_id)) {
        for (ContactId& id : hit.ids) {
          id.primary = false;
        }
        hit.ids.insert(hit.ids.begin(), {ContactIdKind::Account, *account_id, true});
      }
      if (hit.hit_id.empty()) {
        hit.hit_id = *account_id; // a lookup row names its account, not a hit
      }
    }
  }
  if (hit.display_name.empty() && !hit.nickname.empty()) {
    hit.display_name = hit.nickname;
  }
  DirectoryRowKeyFields keys = ReadDirectoryRowKeys(json); // the mesh's shape rule: drop malformed, flag unknown
  hit.signing_public_key_b64 = std::move(keys.signing_public_key_b64);
  hit.kem_public_key_b64 = std::move(keys.kem_public_key_b64);
  hit.kem_binding_b64 = std::move(keys.kem_binding_b64);
  hit.keys_update_needed = keys.keys_update_needed;
  if (const Array* endpoints = json.getArray("endpoints")) {
    ParseDirectoryEndpointsArray(*endpoints, hit.endpoints);
  }
  FlattenDirectoryDevices(hit.ids, hit.multiaddrs, hit.endpoints);
  if (auto floor = json.getIf<int64_t>("initiation_floor")) {
    hit.initiation_floor = *floor;
  }
  if (const Object* icon = json.getObject("icon")) {
    hit.icon = ProfileIconRefFromJson(*icon);
  }
  if (auto kind = json.getString("entity_kind")) {
    hit.entity_kind = *kind;
  }
  if (auto seq = json.getIf<int64_t>("seq")) {
    hit.seq = *seq;
  }
  if (auto expires = json.getString("expires_at")) {
    hit.expires_at = *expires;
  }
  if (const Object* caps = json.getObject("capabilities")) {
    hit.has_capabilities = true;
    hit.circuit_relay = caps->getIf<bool>("circuit_relay").value_or(false);
    hit.media_relay = caps->getIf<bool>("media_relay").value_or(false);
    hit.dht = caps->getIf<bool>("dht").value_or(false);
    hit.ledger_gateway = caps->getIf<bool>("ledger_gateway").value_or(false);
  }
  return hit;
}

} // namespace pp::core
