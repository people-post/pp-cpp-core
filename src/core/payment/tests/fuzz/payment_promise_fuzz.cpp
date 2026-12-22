// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a payment promise a contact sends in a control message
// (PaymentPromiseCodec::Decode). The input is the promise's JSON. What decodes encodes to JSON that decodes to the same
// encoding.

#include "core/payment/PaymentPromiseCodec.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using pp::core::PaymentPromiseCodec;
  const auto promise = PaymentPromiseCodec::Decode(std::string(reinterpret_cast<const char*>(data), size));
  if (!promise) {
    return 0;
  }
  const auto once = PaymentPromiseCodec::Encode(promise.value());
  if (!once) {
    return 0;
  }
  const auto again = PaymentPromiseCodec::Decode(once.value());
  if (!again) {
    std::abort();
  }
  const auto twice = PaymentPromiseCodec::Encode(again.value());
  if (!twice || twice.value() != once.value()) {
    std::abort();
  }
  return 0;
}
