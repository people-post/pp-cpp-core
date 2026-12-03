#include "core/people/OwnedRelays.h"

#include <set>
#include <span>
#include <utility>

namespace pp::core {

namespace {

Roe<void> CheckList(const std::vector<RelayId>& relays) {
  if (relays.size() > kMaxOwnedRelays) {
    return Error("owned_relays: more than 8 relays");
  }
  std::set<RelayId> seen;
  for (const RelayId& relay : relays) {
    if (relay.empty()) {
      return Error("owned_relays: a relay id that names none");
    }
    if (!seen.insert(relay).second) {
      return Error("owned_relays: a relay twice");
    }
  }
  return {};
}

} // namespace

Roe<std::vector<RelayId>> ReadOwnedRelays(const pp::ExtArea& ext) {
  const pp::ExtArea::Entry* entry = ext.Find(kOwnedRelaysEntryType);
  if (entry == nullptr) {
    return std::vector<RelayId>{};
  }
  const std::vector<uint8_t>& value = entry->value;
  if (value.empty() || value[0] == 0 || value.size() != 1 + size_t{value[0]} * kRelayIdBytes) {
    return Error("owned_relays: not u8 n (1 to 8) and n relay ids");
  }
  std::vector<RelayId> relays;
  for (size_t at = 1; at < value.size(); at += kRelayIdBytes) {
    relays.push_back(RelayId::FromRaw(std::span<const uint8_t>(value).subspan(at, kRelayIdBytes)).value_or(RelayId{}));
  }
  if (auto checked = CheckList(relays); !checked) {
    return checked.error();
  }
  return relays;
}

Roe<pp::ExtArea> WithOwnedRelays(const pp::ExtArea& ext, const std::vector<RelayId>& relays) {
  if (auto checked = CheckList(relays); !checked) {
    return checked.error();
  }
  std::vector<pp::ExtArea::Entry> entries;
  for (const pp::ExtArea::Entry& entry : ext.entries()) {
    if (entry.type != kOwnedRelaysEntryType) {
      entries.push_back(entry);
    }
  }
  if (!relays.empty()) {
    std::vector<uint8_t> value{static_cast<uint8_t>(relays.size())};
    for (const RelayId& relay : relays) {
      value.insert(value.end(), relay.raw().begin(), relay.raw().end());
    }
    entries.push_back({.type = kOwnedRelaysEntryType, .value = std::move(value)});
  }
  auto area = pp::ExtArea::FromEntries(std::move(entries));
  if (!area) {
    return Error("owned_relays: the card's extension area is full");
  }
  return std::move(area.value());
}

} // namespace pp::core
