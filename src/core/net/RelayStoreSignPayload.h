#pragma once

#include "core/crypto/blob/BlobId.h"

#include "common/ExtArea.h"

#include <cstdint>
#include <string>
#include <vector>

namespace pp::core {

/** Who a hold lets read its blob (STORE.md § Holds): the signed byte is 1 for `accounts`, 2 for `anyone`. */
enum class StoreRead : uint8_t {
  kAccounts = 1,
  kAnyone = 2,
};

// The store's signed calls (pp-specs contracts/relay/STORE.md § The calls): each is `domain ‖ 0x00 ‖ u8 4 ‖
// LenUtf8(audience) ‖ fields ‖ ext area`, the fields in the order of each builder's parameters; the blob id is its 33
// bytes. Empty for an empty audience or an empty id.

/** `store-hold`: `until` 0 for no end. */
std::vector<uint8_t> BuildStoreHoldSignBytes(const std::string& audience, const std::string& account_id,
                                             const BlobId& blob_id, uint64_t byte_length, int64_t until, StoreRead read,
                                             int64_t timestamp, const pp::ExtArea& ext = {});

/** `store-release`. */
std::vector<uint8_t> BuildStoreReleaseSignBytes(const std::string& audience, const std::string& account_id,
                                                const BlobId& blob_id, int64_t timestamp, const pp::ExtArea& ext = {});

/** `store-list`: `after` "" for the start. */
std::vector<uint8_t> BuildStoreListSignBytes(const std::string& audience, const std::string& account_id,
                                             const std::string& after, uint64_t limit, int64_t timestamp,
                                             const pp::ExtArea& ext = {});

/** The signed `put` open of `/pp/relay-store/1.0.0`. */
std::vector<uint8_t> BuildStorePutSignBytes(const std::string& audience, const std::string& account_id,
                                            const BlobId& blob_id, int64_t timestamp, const pp::ExtArea& ext = {});

/** The signed `get` open of `/pp/relay-store/1.0.0`. */
std::vector<uint8_t> BuildStoreGetSignBytes(const std::string& audience, const std::string& account_id,
                                            const BlobId& blob_id, int64_t timestamp, const pp::ExtArea& ext = {});

} // namespace pp::core
