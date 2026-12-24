#pragma once

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoTypes.h"
#include "crypto/Secret.h"

#include <optional>
#include "core/types/CommonNames.h"

namespace pp::core {

/** A profile DEK held as a secret: wiped when it goes, on every path. */
using DekKey = pp::crypto::SecretArray<kDataEncryptionKeySize>;

/**
 * `bytes` as a DEK, then wiped (its whole capacity) whatever its size: nothing when it is not a DEK. Code that takes a
 * DEK in a vector calls this first, so no path after it has a plain DEK left to wipe.
 */
inline std::optional<DekKey> TakeDek(ByteVector& bytes) {
  auto key = DekKey::CopyOf(bytes);
  pp::crypto::WipeWhole(bytes);
  return key;
}

/** A plain copy of `key`, for an interface that takes a vector; the receiver wipes it. */
inline ByteVector PlainDek(const DekKey& key) {
  const auto bytes = key.View();
  return ByteVector(bytes.begin(), bytes.end());
}

} // namespace pp::core
