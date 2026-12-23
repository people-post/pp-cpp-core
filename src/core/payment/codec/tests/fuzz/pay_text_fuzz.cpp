// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): payment text a wallet scans or the user pastes: a
// payment request (ReadPayRequest), and the decimal amounts and references inside one (ReadPayDecimal,
// ReadPayReference). The input is the text. What reads writes back (PayRequestText, the decimal, PayReferenceText) to
// text that reads the same: a request's JSON is never over what its text may carry.

#include "core/payment/codec/PayReference.h"
#include "core/payment/codec/PayRequest.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string_view text(reinterpret_cast<const char*>(data), size);

  static const std::vector<std::string> kHeld = {"pp-testnet"};
  const PayRequestRead read = ReadPayRequest(text, kHeld);
  if (read.verdict != PayRequestVerdict::kMalformed) {
    const std::string written = PayRequestText(read.request);
    const PayRequestRead again = ReadPayRequest(written, kHeld);
    if (written.empty() || again.verdict != read.verdict || again.request != read.request) {
      std::abort();
    }
  }
  if (const auto value = ReadPayDecimal(text)) {
    if (std::to_string(*value) != text) {
      std::abort();
    }
  }
  if (const auto reference = ReadPayReference(text)) {
    if (PayReferenceText(*reference) != text) {
      std::abort();
    }
  }
  return 0;
}
