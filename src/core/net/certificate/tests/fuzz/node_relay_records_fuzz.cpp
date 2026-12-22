// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the node relay records a relay receives in HTTP bodies
// from anyone (ReceiveRelayInvite, ReceiveRelayOfferSet, ReceiveRelayEndSet, and the readers below them). The input is
// one JSON object: `kind` ("invite", "offer" or "end"), the relay's side (`relay_id`, `owner`, `owner_key_b64`,
// `invitee`, `now_ms`; for an end notice `grace_s` and the notice it holds, `held`) and the record (`record`), so a
// seed made from pp-specs' node_relay vectors passes the signature. A record that reads writes back to JSON that reads
// the same.

#include "core/net/certificate/NodeRelayRecords.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <string>
#include <vector>

namespace {

using pp::common::DumpJson;
using pp::common::Object;

// What reads writes JSON that reads to the same JSON again.
template <typename FromJson, typename ToJson>
void CheckRoundTrip(const Object& record, FromJson from_json, ToJson to_json) {
  const auto read = from_json(record);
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
  const auto frame = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!frame) {
    return 0;
  }
  const Object* record = frame->getObject("record");
  if (record == nullptr) {
    return 0;
  }
  const std::string kind = frame->getString("kind").value_or("");
  const auto relay_id =
      pp::core::RelayId::Parse(frame->getString("relay_id").value_or("")).value_or(pp::core::RelayId());
  const std::string owner = frame->getString("owner").value_or("");
  const std::string owner_key_b64 = frame->getString("owner_key_b64").value_or("");
  const std::string invitee = frame->getString("invitee").value_or("");
  const int64_t now_ms = frame->getOrDefault<int64_t>("now_ms", 0);

  if (kind == "invite") {
    (void)pp::core::ReceiveRelayInvite(*record, relay_id, owner, invitee, owner_key_b64, 0, now_ms);
    CheckRoundTrip(*record, pp::core::RelayInviteFromJson, pp::core::RelayInviteToJson);
  } else if (kind == "offer") {
    const std::vector<std::string> networks{"pp-devnet"};
    const pp::core::RelayMailboxLimits enforced{30, 100000, 1ULL << 30};
    (void)pp::core::ReceiveRelayOfferSet(*record, relay_id, owner, owner_key_b64, {}, networks, now_ms, enforced);
    CheckRoundTrip(*record, pp::core::RelayOfferFromJson, pp::core::RelayOfferToJson);
  } else if (kind == "end") {
    std::optional<pp::core::RelayEndNotice> held;
    if (const Object* held_json = frame->getObject("held")) {
      if (auto read = pp::core::RelayEndNoticeFromJson(*held_json)) {
        held = std::move(read.value());
      }
    }
    const uint64_t grace_s = frame->getNonNegInt("grace_s").value_or(30 * 86400);
    (void)pp::core::ReceiveRelayEndSet(*record, relay_id, owner, owner_key_b64, held, grace_s, now_ms);
    CheckRoundTrip(*record, pp::core::RelayEndNoticeFromJson, pp::core::RelayEndNoticeToJson);
  }
  (void)pp::core::RelayMembershipOf(*record);
  return 0;
}
