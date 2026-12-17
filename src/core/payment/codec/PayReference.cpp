#include "core/payment/codec/PayReference.h"

#include "core/payment/codec/internal/Base64Url.h"

#include <algorithm>

namespace pp::core {

std::string PayReferenceText(const PayReferenceBytes& bytes) {
  return std::string(kPayReferencePrefix) + internal::Base64UrlEncodeUnpadded(bytes.data(), bytes.size());
}

std::optional<PayReferenceBytes> ReadPayReference(const std::string_view text) {
  if (text.size() != kPayReferenceSize || !text.starts_with(kPayReferencePrefix)) {
    return std::nullopt;
  }
  const auto decoded = internal::Base64UrlDecodeUnpadded(text.substr(kPayReferencePrefix.size()));
  if (!decoded || decoded->size() != kPayReferenceRandomBytes) {
    return std::nullopt;
  }
  PayReferenceBytes bytes{};
  std::copy(decoded->begin(), decoded->end(), bytes.begin());
  return bytes;
}

} // namespace pp::core
