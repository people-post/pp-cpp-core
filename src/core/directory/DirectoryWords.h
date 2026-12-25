#pragma once

/**
 * The people directory's words (pp-specs programs/dependency-graph DG008): who a person is in the directory and on a
 * stored contact. Contacts are made of these words, so they sit below both the people code and the directory's client.
 * They are core's own since v8.0.0, with the fields pp-cpp-mesh-types' types had, so a stored contact and the
 * directory's answer read and write the same bytes as before.
 */

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {

/**
 * What kind of id a `ContactId` is: an account (a person, the communicating identity and its relay inbox), a device's
 * PeerId, a blockchain account (CAIP-10, for find and lookup), or another.
 */
enum class ContactIdKind { Account, PeerId, Blockchain, Custom };

/** One id of a person or a device, and whether it is the primary one. */
struct ContactId {
  ContactIdKind kind = ContactIdKind::Account;
  std::string value;
  bool primary = false;
};

/** A person's public icon in the directory (a plaintext CDN reference). */
struct ProfileIconRef {
  std::string url;
  std::string blob_id;
  std::string kind;

  bool empty() const { return url.empty() && blob_id.empty(); }
};

/** One of a person's devices as the directory lists it. */
struct DirectoryDevice {
  /** The device's PeerId, as text. */
  std::string peer_id;
  /** Its addresses, opaque strings. */
  std::vector<std::string> multiaddrs;
  /** Unix ms. */
  int64_t updated_at = 0;
  /**
   * The relays the device names, as read, within the codec's bound (DirectoryCodecs.h: kMaxDeviceRelays names, each at
   * most kMaxDeviceRelayBytes). Which of them the mesh dials is the mesh's rule, applied where a row becomes its input.
   * Empty: none named.
   */
  std::vector<std::string> relays;
};

/** One person as the directory answers: names, ids, keys as bytes, devices, icon. */
struct DirectoryHit {
  std::string hit_id;
  std::string display_name;
  std::string nickname;
  std::vector<ContactId> ids;
  std::optional<std::string> account_id;
  /**
   * The account's keys and their binding, as a key card carries them (pp-specs `vectors/account_card_vectors.json`,
   * `kem_binding_vectors.json`): `signing_public_key_b64` and `kem_public_key_b64` are typed blobs (the algorithm id
   * byte, then the key); `kem_binding_b64` is the KEM binding v2 blob, `u8 2 ‖ ext area ‖ LenBytes signature (typed)`,
   * the account's signature binding the KEM key to it. Read for their shape only; the key card verifies them.
   */
  std::optional<std::string> signing_public_key_b64;
  std::optional<std::string> kem_public_key_b64;
  std::optional<std::string> kem_binding_b64;
  /**
   * A key or the binding names an algorithm, or the binding a version, this build does not know: the bytes are kept
   * as received, and the app reads the peer as "needs a newer app" rather than as having bad keys.
   */
  bool keys_update_needed = false;
  /** The person's devices. */
  std::vector<DirectoryDevice> endpoints;
  std::vector<std::string> multiaddrs;
  /** Initiation floor in pp_credit minor units; missing on the wire: 0. */
  int64_t initiation_floor = 0;
  std::optional<ProfileIconRef> icon;
  /** `person` or `mesh_node`; empty is read as a person by people search. */
  std::string entity_kind;
  int64_t seq = 0;
  std::string expires_at;
  /** The capabilities a provider may list with the hit. */
  bool has_capabilities = false;
  bool circuit_relay = false;
  bool media_relay = false;
  bool dht = false;
  bool ledger_gateway = false;
};

/** The device updated last (the first of equals), or null when there is none. */
const DirectoryDevice* PreferredDirectoryDevice(const std::vector<DirectoryDevice>& devices);

/**
 * Adds each device's PeerId to `ids` (once) and, when there are devices, replaces `addresses` with theirs (once each),
 * newest device first; ids of other kinds are kept.
 */
void FlattenDirectoryDevices(std::vector<ContactId>& ids, std::vector<std::string>& addresses,
                             const std::vector<DirectoryDevice>& devices);

} // namespace pp::core
