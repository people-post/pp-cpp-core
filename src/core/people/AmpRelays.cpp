#include "core/people/internal/AmpRelays.h"

#include <set>
#include <span>
#include <utility>

namespace pp::core {

namespace {

Roe<void> CheckList(const std::vector<AmpRelay>& relays) {
  if (relays.size() > kMaxAmpRelays) {
    return Error("amp_relays: more than 4 relays");
  }
  std::set<RelayId> seen;
  for (const AmpRelay& relay : relays) {
    if (relay.relay_id.empty()) {
      return Error("amp_relays: a relay id that names none");
    }
    if (!seen.insert(relay.relay_id).second) {
      return Error("amp_relays: a relay twice");
    }
    if (relay.hints.size() > kMaxAmpRelayHints) {
      return Error("amp_relays: more than 4 address hints for a relay");
    }
    for (const std::string& hint : relay.hints) {
      if (hint.empty() || hint.size() > kMaxAmpRelayHintBytes) {
        return Error("amp_relays: an address hint empty or over 256 bytes");
      }
    }
  }
  return {};
}

/** `ext`'s entries but `type`'s, then `value` as `type`'s when it is not empty. */
Roe<pp::ExtArea> Replace(const pp::ExtArea& ext, const uint16_t type, std::vector<uint8_t> value, const char* what) {
  std::vector<pp::ExtArea::Entry> entries;
  for (const pp::ExtArea::Entry& entry : ext.entries()) {
    if (entry.type != type) {
      entries.push_back(entry);
    }
  }
  if (!value.empty()) {
    entries.push_back({.type = type, .value = std::move(value)});
  }
  auto area = pp::ExtArea::FromEntries(std::move(entries));
  if (!area) {
    return Error(std::string(what) + ": the card's extension area is full");
  }
  return std::move(area.value());
}

void PutU64(std::vector<uint8_t>& out, const uint64_t v) {
  for (int shift = 56; shift >= 0; shift -= 8) {
    out.push_back(static_cast<uint8_t>(v >> shift));
  }
}

} // namespace

Roe<std::vector<AmpRelay>> ReadAmpRelays(const pp::ExtArea& ext) {
  const pp::ExtArea::Entry* entry = ext.Find(kAmpRelaysEntryType);
  if (entry == nullptr) {
    return std::vector<AmpRelay>{};
  }
  const std::span<const uint8_t> value(entry->value);
  const auto malformed = [] { return Error("amp_relays: not u8 n and n × (relay id, u8 h, h hints)"); };
  if (value.empty() || value[0] == 0) {
    return malformed();
  }
  size_t at = 1;
  std::vector<AmpRelay> relays;
  for (uint8_t i = 0; i < value[0]; ++i) {
    if (at + kRelayIdBytes + 1 > value.size()) {
      return malformed();
    }
    AmpRelay relay;
    relay.relay_id = RelayId::FromRaw(value.subspan(at, kRelayIdBytes)).value_or(RelayId{});
    at += kRelayIdBytes;
    const uint8_t hints = value[at++];
    for (uint8_t h = 0; h < hints; ++h) {
      if (at + 8 > value.size()) {
        return malformed();
      }
      uint64_t size = 0;
      for (size_t b = 0; b < 8; ++b) {
        size = (size << 8) | value[at + b];
      }
      at += 8;
      if (size > kMaxAmpRelayHintBytes || at + size > value.size()) {
        return malformed();
      }
      relay.hints.emplace_back(value.begin() + static_cast<std::ptrdiff_t>(at),
                               value.begin() + static_cast<std::ptrdiff_t>(at + size));
      at += size;
    }
    relays.push_back(std::move(relay));
  }
  if (at != value.size()) {
    return malformed();
  }
  if (auto checked = CheckList(relays); !checked) {
    return checked.error();
  }
  return relays;
}

Roe<pp::ExtArea> WithAmpRelays(const pp::ExtArea& ext, const std::vector<AmpRelay>& relays) {
  if (auto checked = CheckList(relays); !checked) {
    return checked.error();
  }
  std::vector<uint8_t> value;
  if (!relays.empty()) {
    value.push_back(static_cast<uint8_t>(relays.size()));
    for (const AmpRelay& relay : relays) {
      value.insert(value.end(), relay.relay_id.raw().begin(), relay.relay_id.raw().end());
      value.push_back(static_cast<uint8_t>(relay.hints.size()));
      for (const std::string& hint : relay.hints) {
        PutU64(value, hint.size());
        value.insert(value.end(), hint.begin(), hint.end());
      }
    }
  }
  return Replace(ext, kAmpRelaysEntryType, std::move(value), "amp_relays");
}

DeliveryMode ReadDeliveryMode(const pp::ExtArea& ext) {
  const pp::ExtArea::Entry* entry = ext.Find(kDeliveryEntryType);
  if (entry != nullptr && entry->value.size() == 1 && entry->value[0] == static_cast<uint8_t>(DeliveryMode::All)) {
    return DeliveryMode::All;
  }
  return DeliveryMode::First;
}

Roe<pp::ExtArea> WithDeliveryMode(const pp::ExtArea& ext, const DeliveryMode mode) {
  std::vector<uint8_t> value;
  if (mode != DeliveryMode::First) {
    value.push_back(static_cast<uint8_t>(mode));
  }
  return Replace(ext, kDeliveryEntryType, std::move(value), "delivery");
}

} // namespace pp::core
