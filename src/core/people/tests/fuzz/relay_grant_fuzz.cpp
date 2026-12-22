// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a relay grant from outside, as a relay reads the one a
// send carries (ReceiveRelayGrant, and RelayGrantFromJson below it). The input is one JSON object: the receiver's side
// (`recipient_account_id`, `sender_account_id`, `recipient_public_key_b64`, `now_ms`) and `grant`, so a seed made from
// pp-specs' relay_grant vectors passes the signature. A grant that reads writes back to JSON that reads the same.

#include "core/people/RelayGrantSigner.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const auto frame = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!frame) {
    return 0;
  }
  const pp::common::Object* grant = frame->getObject("grant");
  if (grant == nullptr) {
    return 0;
  }
  (void)ReceiveRelayGrant(*grant, frame->getString("recipient_account_id").value_or(""),
                          frame->getString("sender_account_id").value_or(""),
                          frame->getString("recipient_public_key_b64").value_or(""),
                          frame->getOrDefault<int64_t>("now_ms", 0));
  if (const auto read = RelayGrantFromJson(*grant)) {
    const pp::common::Object once = RelayGrantToJson(read.value());
    const auto again = RelayGrantFromJson(once);
    if (!again || pp::common::DumpJson(RelayGrantToJson(again.value())) != pp::common::DumpJson(once)) {
      std::abort();
    }
  }
  return 0;
}
