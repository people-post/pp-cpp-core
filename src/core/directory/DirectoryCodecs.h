#pragma once

/**
 * The JSON of the people directory's words (DirectoryWords.h): a contact's ids and the kind's spelling, the icon, a
 * person's devices, and a whole directory hit. A stored contact, a record a device keeps or sends, and the directory's
 * answer all use these, so the bytes they write never change.
 */

#include "core/directory/DirectoryWords.h"

#include "common/Value.h"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core {

/** `account`, `peer_id`, `blockchain` or `custom`. */
std::string ContactIdKindToString(ContactIdKind kind);
/** The kind a spelling names; an unknown spelling (the retired `relay_user` among them) reads as `custom`. */
ContactIdKind ContactIdKindFromString(const std::string& value);

pp::common::Value ContactIdsToJson(const std::vector<ContactId>& ids);
/** Appends the ids under `json`'s `ids`; an entry with no value is skipped. */
void AppendContactIdsFromJson(const pp::common::Object& json, std::vector<ContactId>& ids);

pp::common::Value MultiaddrsToJson(const std::vector<std::string>& multiaddrs);
void ParseMultiaddrsArray(const pp::common::Array& arr, std::vector<std::string>& multiaddrs);

/**
 * The bound on a device's relays as read: at most kMaxDeviceRelays names, each a name by IsDeviceRelayName. Another
 * entry is dropped; past the count, the first ones are kept in their order. The bound is wider than the mesh's rule for
 * the relays a host names (at most 4, each a PeerId's text: base58, at most 46 characters), so a row that rule keeps
 * whole reads back the same. Which names the mesh dials is its own rule, applied where it takes a row.
 */
inline constexpr size_t kMaxDeviceRelays = 8;
inline constexpr size_t kMaxDeviceRelayBytes = 128;

/** A name a device's relays may hold: 1 to kMaxDeviceRelayBytes ASCII letters and digits. */
bool IsDeviceRelayName(std::string_view name);

pp::common::Value DirectoryEndpointsToJson(const std::vector<DirectoryDevice>& endpoints);
/** Appends each device with a PeerId; its relays are kept within the bound above. */
void ParseDirectoryEndpointsArray(const pp::common::Array& arr, std::vector<DirectoryDevice>& endpoints);

std::optional<ProfileIconRef> ProfileIconRefFromJson(const pp::common::Object& json);
pp::common::Object ProfileIconRefToJson(const ProfileIconRef& icon);

/**
 * A directory row's key fields, as a key card carries them: typed keys and the KEM binding v2 blob. Read for their
 * shape only, by the mesh's rule, as far as a carrier can go in the receiver's order (version, parse, algorithms): a
 * malformed field, or a binding older than v2, is dropped (absent: the row carries no usable keys); one of an algorithm
 * or binding version this build does not know is kept as received and flags `keys_update_needed` (the account needs a
 * newer app here, its keys are not bad). Nothing is verified: that is the key card's (VerifyKeyCard).
 */
struct DirectoryRowKeyFields {
  std::optional<std::string> signing_public_key_b64;
  std::optional<std::string> kem_public_key_b64;
  std::optional<std::string> kem_binding_b64;
  bool keys_update_needed = false;
};
DirectoryRowKeyFields ReadDirectoryRowKeys(const pp::common::Object& row);

pp::common::Object DirectoryHitToJson(const DirectoryHit& hit);
DirectoryHit DirectoryHitFromJson(const pp::common::Object& json);

} // namespace pp::core
