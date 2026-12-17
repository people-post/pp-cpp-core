#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core::internal {

/**
 * Unpadded base64url (RFC 4648 § 5), the codec's own: pp_core_payment_codec links pp-cpp-common alone, so it does not
 * take pp-cpp-crypto's. Private to the codec.
 */
std::string Base64UrlEncodeUnpadded(const uint8_t* data, size_t size);
inline std::string Base64UrlEncodeUnpadded(std::string_view bytes) {
  return Base64UrlEncodeUnpadded(reinterpret_cast<const uint8_t*>(bytes.data()), bytes.size());
}

/**
 * The bytes of canonical unpadded base64url: only `A–Z a–z 0–9 - _`, no `=`, no length of 1 mod 4, and the unused low
 * bits of the last character zero (so each byte string has one text). Nullopt for anything else.
 */
std::optional<std::vector<uint8_t>> Base64UrlDecodeUnpadded(std::string_view text);

} // namespace pp::core::internal
