#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"

#include <span>
#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * AEAD for at-rest blobs under a profile DEK (AAD binds purpose + profile). The DEK and the plaintext are read through
 * spans, so a key held as a secret (crypto::SecretArray) goes in through its View() with no plain copy.
 */
class FileCipher {
public:
  static std::string BuildAad(std::string_view purpose, std::string_view profile_id, uint8_t schema_version = 1);
  static Roe<ByteVector> Encrypt(std::span<const uint8_t> dek, std::span<const uint8_t> plaintext,
                                 std::string_view aad);
  static Roe<ByteVector> Decrypt(std::span<const uint8_t> dek, const ByteVector& blob, std::string_view aad);
  /** The same, consuming the blob: it is decrypted in place, so peak memory is the blob alone. */
  static Roe<ByteVector> Decrypt(std::span<const uint8_t> dek, ByteVector&& blob, std::string_view aad);
};

} // namespace pp::core
