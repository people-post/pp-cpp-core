#include "core/directory/DirectoryWords.h"

#include <algorithm>

namespace pp::core {

const DirectoryDevice* PreferredDirectoryDevice(const std::vector<DirectoryDevice>& devices) {
  const DirectoryDevice* best = nullptr;
  for (const DirectoryDevice& device : devices) {
    if (best == nullptr || device.updated_at > best->updated_at) {
      best = &device;
    }
  }
  return best;
}

void FlattenDirectoryDevices(std::vector<ContactId>& ids, std::vector<std::string>& addresses,
                             const std::vector<DirectoryDevice>& devices) {
  std::vector<const DirectoryDevice*> newest_first;
  newest_first.reserve(devices.size());
  for (const DirectoryDevice& device : devices) {
    newest_first.push_back(&device);
  }
  std::stable_sort(newest_first.begin(), newest_first.end(),
                   [](const DirectoryDevice* a, const DirectoryDevice* b) { return a->updated_at > b->updated_at; });
  std::vector<std::string> merged;
  for (const DirectoryDevice* device : newest_first) {
    const bool known = std::any_of(ids.begin(), ids.end(), [&](const ContactId& id) {
      return id.kind == ContactIdKind::PeerId && id.value == device->peer_id;
    });
    if (!device->peer_id.empty() && !known) {
      ids.push_back({ContactIdKind::PeerId, device->peer_id, false});
    }
    for (const std::string& address : device->multiaddrs) {
      if (!address.empty() && std::find(merged.begin(), merged.end(), address) == merged.end()) {
        merged.push_back(address);
      }
    }
  }
  if (!devices.empty()) {
    addresses = std::move(merged);
  }
}

} // namespace pp::core
