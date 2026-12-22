// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the answers a relay we chose sends the app: `offers`
// (ReadRelayOffersAnswer), the store's calls (StoreHoldAnswerFromJson, StoreUsageFromJson, StoreListPageFromJson,
// StoreNeedFromJson), the owner's calls (RelayOwnerStatusFromJson, RelayOwnerMembersPageFromJson), a quote
// (RelayPayQuoteFromJson), the relay's limits (RelayLimitsFromJson), and a locker server's record
// (LockerRecordFromJson). The input is one JSON object: the app's side of the relay (`relay_id`, `owner`,
// `owner_key_b64`) and the answer (`answer`), so a seed made from pp-specs' node_relay vectors passes the offers'
// signatures. Every answer but `offers` and the locker's record (read only) writes back to JSON that reads the same.

#include "core/net/LockerClient.h"
#include "core/net/RelayOwner.h"
#include "core/net/RelayPayment.h"
#include "core/net/RelayStore.h"
#include "core/net/certificate/RelayLimits.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>

namespace {

using pp::common::DumpJson;
using pp::common::Object;

template <typename FromJson, typename ToJson>
void CheckRoundTrip(const Object& answer, FromJson from_json, ToJson to_json) {
  const auto read = from_json(answer);
  if (!read) {
    return;
  }
  const Object once = to_json(read.value());
  const auto again = from_json(once);
  if (!again || DumpJson(to_json(again.value())) != DumpJson(once)) {
    std::abort();
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const auto frame = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!frame) {
    return 0;
  }
  const Object* answer = frame->getObject("answer");
  if (answer == nullptr) {
    return 0;
  }
  const auto relay_id = RelayId::Parse(frame->getString("relay_id").value_or("")).value_or(RelayId());
  (void)ReadRelayOffersAnswer(*answer, relay_id, frame->getString("owner").value_or(""),
                              frame->getString("owner_key_b64").value_or(""));

  CheckRoundTrip(*answer, StoreHoldAnswerFromJson, StoreHoldAnswerToJson);
  CheckRoundTrip(*answer, StoreUsageFromJson, StoreUsageToJson);
  CheckRoundTrip(*answer, StoreListPageFromJson, StoreListPageToJson);
  if (const auto* need = answer->getArray("need")) {
    if (const auto read = StoreNeedFromJson(*need)) {
      const Value once = StoreNeedToJson(*read);
      const auto* once_array = pp::common::asArray(once);
      const auto again = once_array != nullptr ? StoreNeedFromJson(*once_array) : std::nullopt;
      if (!again || *again != *read) {
        std::abort();
      }
    }
  }
  CheckRoundTrip(*answer, RelayOwnerStatusFromJson, RelayOwnerStatusToJson);
  CheckRoundTrip(*answer, RelayOwnerMembersPageFromJson, RelayOwnerMembersPageToJson);
  CheckRoundTrip(*answer, RelayPayQuoteFromJson, RelayPayQuoteToJson);
  CheckRoundTrip(*answer, RelayLimitsFromJson, RelayLimitsToJson);
  (void)LockerRecordFromJson(*answer);
  return 0;
}
