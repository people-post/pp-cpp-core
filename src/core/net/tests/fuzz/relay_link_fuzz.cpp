// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a relay link or a node claim code in text from outside:
// a chat line, a pasted or scanned code, a node's answer (FindRelayLink, FindNodeClaimCode). The input is the text.
// What is found writes (EncodeRelayLink, EncodeNodeClaimCode) text that is found as the same value.

#include "core/net/NodeClaimCode.h"
#include "core/net/RelayLink.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

namespace {

template <typename Find, typename Encode>
void CheckRoundTrip(const std::string& text, Find find, Encode encode) {
  const auto found = find(text);
  if (!found) {
    return;
  }
  // A written link keeps its addresses only while it fits: what it writes is found back whole.
  const auto once = encode(found.value());
  if (!once) {
    return;
  }
  const auto again = find(once.value());
  if (!again) {
    std::abort();
  }
  const auto twice = encode(again.value());
  if (!twice || twice.value() != once.value()) {
    std::abort();
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string text(reinterpret_cast<const char*>(data), size);
  CheckRoundTrip(text, FindRelayLink, [](const NodeRelayLink& link) { return EncodeRelayLink(link); });
  CheckRoundTrip(text, FindNodeClaimCode, [](const NodeClaimCode& code) { return EncodeNodeClaimCode(code); });
  return 0;
}
