#pragma once

#include "core/crypto/CryptoUtil.h"
#include "crypto/Secret.h"

#include <optional>
#include <sodium.h>
#include <span>
#include <string_view>

namespace pp::core {

/** An HKDF-SHA256 pseudorandom key, held as a secret: wiped when it goes, on every path. */
using HkdfPrk = pp::crypto::SecretArray<crypto_kdf_hkdf_sha256_KEYBYTES>;

/** HKDF-SHA256 extract of `ikm` under `salt` (libsodium); nothing when it fails. Expand from `View().data()`. */
inline std::optional<HkdfPrk> ExtractPrk(std::string_view salt, std::span<const uint8_t> ikm) {
  EnsureSodiumInit();
  return HkdfPrk::Filled([&](std::span<uint8_t, crypto_kdf_hkdf_sha256_KEYBYTES> prk) {
    return crypto_kdf_hkdf_sha256_extract(prk.data(), reinterpret_cast<const unsigned char*>(salt.data()), salt.size(),
                                          ikm.data(), ikm.size()) == 0;
  });
}

} // namespace pp::core
