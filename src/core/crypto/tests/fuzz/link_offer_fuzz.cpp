// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a link offer the main device scans or the user pastes:
// the payload found in what was scanned (FindLinkPayload, text after the offer's prefix or a binary payload) and the
// offer read from it (ReadLinkOffer). The input is what was scanned. A payload found writes (LinkPayloadText) text in
// which the same payload is found.

#include "core/crypto/LinkHandshake.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string_view input(reinterpret_cast<const char*>(data), size);

  (void)ReadLinkOffer(std::span<const uint8_t>(data, size));
  if (const auto payload = FindLinkPayload(kLinkOfferTextPrefix, input)) {
    (void)ReadLinkOffer(*payload);
    const auto again = FindLinkPayload(kLinkOfferTextPrefix, LinkPayloadText(kLinkOfferTextPrefix, *payload));
    if (!again || *again != *payload) {
      std::abort();
    }
  }
  return 0;
}
