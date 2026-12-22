// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the get_card messages one device sends another over
// Amp, where any peer can ask (DecodeAccountCardRequest) and the asked device answers (DecodeAccountCardReply, then
// the card's checks). The input is one message's text, read as both. What decodes encodes to text that decodes to the
// same encoding.

#include "core/people/AccountCardRequest.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

namespace {

// pp-specs vectors/account_card_vectors.json: now_ms.
constexpr int64_t kNowMs = 1761235200000;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string text(reinterpret_cast<const char*>(data), size);

  if (const auto request = DecodeAccountCardRequest(text)) {
    const std::string once = EncodeAccountCardRequest(request.value());
    const auto again = DecodeAccountCardRequest(once);
    if (!again || EncodeAccountCardRequest(again.value()) != once) {
      std::abort();
    }
  }

  if (const auto reply = DecodeAccountCardReply(text)) {
    const std::string once = EncodeAccountCardReply(reply.value());
    const auto again = DecodeAccountCardReply(once);
    if (!again || EncodeAccountCardReply(again.value()) != once) {
      std::abort();
    }
    // What AcceptCardReply (the peers module, built only with an app) checks of it before its own rules.
    if (reply.value().card) {
      (void)VerifyAccountCard(*reply.value().card, kNowMs);
    }
    if (reply.value().key_card) {
      (void)VerifyKeyCard(*reply.value().key_card);
    }
  }
  return 0;
}
