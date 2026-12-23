// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a card the user opens or pastes: a card file
// (ReadCardFile, and ReadCardFileChecked as an app that shows contacts reads it) and a card's text anywhere in pasted
// words (FindCardText). The input is the text, read at the pp-specs card vectors' now_ms, so a seed made from their
// file cases reaches the signatures. A card that reads writes back (CardFileJson, CardText) to text that reads as the
// same card.

#include "core/people/CardMessaging.h"
#include "core/people/card/Card.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

namespace {

// pp-specs vectors/card_vectors.json: now_ms.
constexpr int64_t kNowMs = 1796342400000;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string_view text(reinterpret_cast<const char*>(data), size);

  (void)ReadCardFileChecked(text, kNowMs);
  if (const auto read = ReadCardFile(text, kNowMs)) {
    // A card CardFileJson refuses is skipped, not an error: an earlier file's keys read, but their holders did not
    // sign them, so they do not write back (the pp-specs `*_v1` card files).
    if (const auto json = CardFileJson(read->card)) {
      const auto again = ReadCardFile(*json, kNowMs);
      if (!again || again->card != read->card) {
        std::abort();
      }
    }
  }
  if (const auto found = FindCardText(text)) {
    if (const auto written = CardText(found->card)) {
      const auto again = FindCardText(*written);
      if (!again || again->card != found->card) {
        std::abort();
      }
    }
  }
  return 0;
}
