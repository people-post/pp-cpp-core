#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace pp::core {

/**
 * A relay payment's reference (pp-specs contracts/relay/PAYMENT.md § The reference): the whole `meta` of the ledger
 * transfer that pays one quote, chosen by the relay from 16 random bytes and used for that quote alone.
 *
 *   pp-pay/1:<base64url, unpadded, of 16 bytes>        31 bytes of ASCII
 *
 * In pp_core_payment_codec, which links pp-cpp-common alone: a wallet takes it without the rest of pp-cpp-core.
 */
inline constexpr std::string_view kPayReferencePrefix = "pp-pay/1:";
inline constexpr size_t kPayReferenceRandomBytes = 16;
/** The text's length: the prefix and 22 characters. */
inline constexpr size_t kPayReferenceSize = 31;

using PayReferenceBytes = std::array<uint8_t, kPayReferenceRandomBytes>;

/** The reference for `bytes` (the relay draws them from its CSPRNG). */
std::string PayReferenceText(const PayReferenceBytes& bytes);

/**
 * The bytes of a reference, exactly as a relay writes it: the prefix, then the canonical unpadded base64url of 16
 * bytes, and nothing before or after. Nullopt for anything else (no trimming: it is compared byte for byte with a
 * transfer's `meta`).
 */
std::optional<PayReferenceBytes> ReadPayReference(std::string_view text);

inline bool IsPayReference(const std::string_view text) {
  return ReadPayReference(text).has_value();
}

} // namespace pp::core
