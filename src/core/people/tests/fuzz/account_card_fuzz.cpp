// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): an account card or key card from outside, as a relay
// reads one in a registration and a device in a card file or a directory row (ReceiveAccountCard, IsNewerAccountCard,
// KeyCardFromJson and VerifyKeyCard). The input is the card's JSON, read at the pp-specs account_card vectors' time.
// A card that reads writes back to JSON that reads the same.

#include "core/people/AccountCard.h"

#include "common/ValueJson.h"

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
  const auto json = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!json) {
    return 0;
  }
  AccountCard card;
  const SignedReceipt receipt = ReceiveAccountCard(*json, kNowMs, &card);
  (void)IsNewerAccountCard(*json);
  if (const auto read = AccountCardFromJson(*json)) {
    const pp::common::Object once = AccountCardToJson(read.value());
    const auto again = AccountCardFromJson(once);
    if (!again || pp::common::DumpJson(AccountCardToJson(again.value())) != pp::common::DumpJson(once)) {
      std::abort();
    }
  } else if (receipt.accepted()) {
    std::abort(); // accepted, yet its fields do not read
  }
  if (const auto key_card = KeyCardFromJson(*json)) {
    (void)VerifyKeyCard(key_card.value());
    if (!KeyCardFromJson(KeyCardToJson(key_card.value()))) {
      std::abort();
    }
  }
  return 0;
}
