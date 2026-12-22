// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the entries a contact's card carries in its extension
// area, as the app reads them to reach the contact (ReadAmpRelays, ReadDeliveryMode, ReadOwnedRelays,
// ReadDeviceFeatures). The input's first byte is the card's device count (0 to 7); the rest is the area's entries
// (`ext_b64`'s bytes, ExtArea::DecodeEntries).

#include "core/people/DeviceFeatures.h"
#include "core/people/OwnedRelays.h"
#include "core/people/internal/AmpRelays.h"

#include "common/ExtArea.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  if (size == 0) {
    return 0;
  }
  const size_t device_count = data[0] % 8;
  const auto ext = pp::ExtArea::DecodeEntries(std::span<const uint8_t>(data + 1, size - 1));
  if (!ext) {
    return 0;
  }
  (void)ReadAmpRelays(ext.value());
  (void)ReadDeliveryMode(ext.value());
  (void)ReadOwnedRelays(ext.value());
  if (const auto features = ReadDeviceFeatures(ext.value(), device_count)) {
    if (features->size() != device_count) {
      std::abort(); // one word per device
    }
  }
  return 0;
}
