#pragma once

/**
 * The people directory's words (pp-specs programs/dependency-graph DG008): who a person is in the directory and on a
 * stored contact. Contacts are made of these words, so they sit below both the people code and the directory's client.
 *
 * For now each is the pp-cpp-mesh-types type under core's name, so code moves to these names by spelling alone; they
 * become core's own types, with the same fields, at core's next major.
 */

#include "mesh/types/DirectoryTypes.h"

#include <string>
#include <vector>

namespace pp::core {

/** What kind of id a `ContactId` is: an account (a person), a device's PeerId, a blockchain account, or another. */
using ContactIdKind = mesh::ContactIdKind;
/** One id of a person or a device, and whether it is the primary one. */
using ContactId = mesh::ContactId;
/** A person's public icon in the directory. */
using ProfileIconRef = mesh::ProfileIconRef;
/**
 * One of a person's devices as the directory lists it: its PeerId, its addresses (opaque strings), the relays it names
 * (carried as read) and `updated_at` (Unix ms).
 */
using DirectoryDevice = mesh::DirectoryEndpoint;
/** One person as the directory answers: names, ids, keys as bytes, devices, icon. */
using DirectoryHit = mesh::DirectoryHit;

/** The device updated last, or null when there is none. */
inline const DirectoryDevice* PreferredDirectoryDevice(const std::vector<DirectoryDevice>& devices) {
  return mesh::PreferredDirectoryEndpoint(devices);
}

/** Adds each device's PeerId to `ids` and its addresses to `addresses`, newest device first; other ids are kept. */
inline void FlattenDirectoryDevices(std::vector<ContactId>& ids, std::vector<std::string>& addresses,
                                    const std::vector<DirectoryDevice>& devices) {
  mesh::FlattenDirectoryEndpoints(ids, addresses, devices);
}

} // namespace pp::core
