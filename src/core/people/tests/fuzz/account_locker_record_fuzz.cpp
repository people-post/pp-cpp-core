// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): an account locker record as the locker server answers
// it (ReceiveRecord, and RecordFromJson below it). The input is the record's JSON. A record that reads writes back to
// JSON that reads the same.

#include "core/people/AccountLocker.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  using namespace pp::core::account_locker;
  const auto json = pp::common::TryParseObject(std::string(reinterpret_cast<const char*>(data), size));
  if (!json) {
    return 0;
  }
  LockerSnapshot received;
  const SignedReceipt receipt = ReceiveRecord(*json, &received);
  const auto read = RecordFromJson(*json);
  if (receipt.accepted() && !read) {
    std::abort(); // accepted, yet its fields do not read
  }
  if (read) {
    const pp::common::Object once = RecordToJson(read.value());
    const auto again = RecordFromJson(once);
    if (!again || pp::common::DumpJson(RecordToJson(again.value())) != pp::common::DumpJson(once)) {
      std::abort();
    }
  }
  return 0;
}
