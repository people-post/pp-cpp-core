#include "core/people/DeviceFeatures.h"

#include <algorithm>
#include <utility>

namespace pp::core {

std::optional<std::vector<uint32_t>> ReadDeviceFeatures(const pp::ExtArea& ext, const size_t device_count) {
  const pp::ExtArea::Entry* entry = ext.Find(kDeviceFeaturesEntryType);
  if (entry == nullptr) {
    return std::nullopt;
  }
  const std::vector<uint8_t>& value = entry->value;
  if (value.empty() || size_t{value[0]} != device_count || value.size() != 1 + device_count * 4) {
    return std::nullopt;
  }
  std::vector<uint32_t> features;
  features.reserve(device_count);
  for (size_t at = 1; at < value.size(); at += 4) {
    features.push_back((uint32_t{value[at]} << 24) | (uint32_t{value[at + 1]} << 16) | (uint32_t{value[at + 2]} << 8) |
                       uint32_t{value[at + 3]});
  }
  return features;
}

std::optional<std::vector<uint32_t>> DeviceFeaturesOf(const AccountCard& card) {
  return ReadDeviceFeatures(card.ext, card.devices.size());
}

bool AccountHasFeatures(const AccountCard& card, const uint32_t features) {
  const auto each = DeviceFeaturesOf(card);
  return each && !each->empty() &&
         std::all_of(each->begin(), each->end(), [features](uint32_t f) { return (f & features) == features; });
}

Roe<pp::ExtArea> WithDeviceFeatures(const pp::ExtArea& ext, const std::vector<uint32_t>& features) {
  if (features.size() > 255) {
    return Error("device_features: more than 255 devices");
  }
  std::vector<pp::ExtArea::Entry> entries;
  for (const pp::ExtArea::Entry& entry : ext.entries()) {
    if (entry.type != kDeviceFeaturesEntryType) {
      entries.push_back(entry);
    }
  }
  if (!features.empty()) {
    std::vector<uint8_t> value{static_cast<uint8_t>(features.size())};
    for (const uint32_t f : features) {
      value.push_back(static_cast<uint8_t>(f >> 24));
      value.push_back(static_cast<uint8_t>(f >> 16));
      value.push_back(static_cast<uint8_t>(f >> 8));
      value.push_back(static_cast<uint8_t>(f));
    }
    entries.push_back({.type = kDeviceFeaturesEntryType, .value = std::move(value)});
  }
  auto area = pp::ExtArea::FromEntries(std::move(entries));
  if (!area) {
    return Error("device_features: the card's extension area is full");
  }
  return std::move(area.value());
}

} // namespace pp::core
