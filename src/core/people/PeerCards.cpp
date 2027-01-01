#include "core/people/PeerCards.h"

#include "common/ValueJson.h"

#include <algorithm>
#include <map>
#include <utility>

namespace pp::core {

Object PeerCardRecordToJson(const PeerCardRecord& record) {
  Object json = KeyCardToJson(record.keys);
  json.set("nickname", record.nickname);
  json.set("issued_at", record.issued_at);
  std::vector<Value> devices;
  for (const std::string& peer_id : record.devices) {
    devices.emplace_back(peer_id);
  }
  json.set("devices", ArrayValue(std::move(devices)));
  json.set("source", record.source);
  if (record.newest_card) {
    json.set("newest_card", AccountCardToJson(*record.newest_card));
  }
  if (!record.proven_devices.empty()) {
    std::vector<Value> proven;
    for (const std::string& peer_id : record.proven_devices) {
      proven.emplace_back(peer_id);
    }
    json.set("proven_devices", ArrayValue(std::move(proven)));
  }
  return json;
}

Roe<PeerCardRecord> PeerCardRecordFromJson(const Object& json) {
  auto keys = KeyCardFromJson(json);
  if (!keys) {
    return keys.error();
  }
  PeerCardRecord record;
  record.keys = std::move(keys.value());
  record.nickname = json.getString("nickname").value_or("");
  record.issued_at = json.getIf<int64_t>("issued_at").value_or(0);
  if (const Array* devices = json.getArray("devices")) {
    for (const Value& item : devices->elements) {
      if (auto peer_id = asString(item)) {
        record.devices.push_back(*peer_id);
      }
    }
  }
  record.source = json.getString("source").value_or("");
  if (const Object* newest = json.getObject("newest_card")) {
    if (auto card = AccountCardFromJson(*newest)) {
      record.newest_card = std::move(card.value());
    }
  }
  // Optional: a row without it proves no device. Only devices the row lists, each once.
  if (const Array* proven = json.getArray("proven_devices")) {
    for (const Value& item : proven->elements) {
      if (auto peer_id = asString(item);
          peer_id && std::find(record.devices.begin(), record.devices.end(), *peer_id) != record.devices.end()) {
        record.proven_devices.push_back(*peer_id);
      }
    }
    std::sort(record.proven_devices.begin(), record.proven_devices.end());
    record.proven_devices.erase(std::unique(record.proven_devices.begin(), record.proven_devices.end()),
                                record.proven_devices.end());
  }
  return record;
}

PeerCardRecord MergeKeyCard(std::optional<PeerCardRecord> known, const KeyCard& card, const std::string& source) {
  if (!known) {
    return PeerCardRecord{.keys = card, .source = source};
  }
  if (known->issued_at == 0 && !SameKeys(known->keys, card)) {
    known->keys = card;
    known->source = source;
  }
  return *known;
}

PeerCardRecord MergeAccountCard(std::optional<PeerCardRecord> known, const AccountCard& card,
                                const std::string& source) {
  PeerCardRecord merged = known.value_or(PeerCardRecord{});
  if (known && card.issued_at < known->issued_at) {
    return merged;
  }
  merged.keys = card.keys;
  merged.nickname = card.nickname;
  merged.issued_at = card.issued_at;
  merged.devices = CardDevicePeerIds(card);
  merged.source = source;
  merged.newest_card = card;
  std::erase_if(merged.proven_devices, [&merged](const std::string& device) {
    return std::find(merged.devices.begin(), merged.devices.end(), device) == merged.devices.end();
  });
  return merged;
}

std::vector<AccountCardRelay> KeptRelays(const PeerCardRecord& record) {
  return record.newest_card ? record.newest_card->relays : std::vector<AccountCardRelay>{};
}

std::optional<int64_t> KeptInitiationFloor(const PeerCardRecord& record) {
  if (!record.newest_card) {
    return std::nullopt;
  }
  return record.newest_card->initiation_floor;
}

Object CarriedCardJson(const PeerCardRecord& record) {
  return record.newest_card ? AccountCardToJson(*record.newest_card) : KeyCardToJson(record.keys);
}

namespace {

/** Whether `after` keeps anything `before` did not, where a card came from (`source`) aside. */
bool KeptChanged(const std::optional<PeerCardRecord>& before, const PeerCardRecord& after) {
  if (!before) {
    return true;
  }
  PeerCardRecord same_source = *before;
  same_source.source = after.source;
  return !(same_source == after);
}

} // namespace

PeerCards::PeerCards(IPeerCardStore& store) : store_(store) {
  redirectLogger("PeerCards");
}

Roe<PeerCardRecord> PeerCards::AddKeyCard(const KeyCard& card, const std::string& source) {
  if (auto checked = VerifyKeyCard(card); !checked) {
    return checked.error();
  }
  std::function<void(const std::string&)> kept_changed;
  PeerCardRecord merged;
  {
    std::lock_guard lock(mutex_);
    auto known = store_.Get(card.account_id);
    if (!known) {
      return known.error();
    }
    const std::optional<PeerCardRecord> kept_before = known.value();
    merged = MergeKeyCard(std::move(known.value()), card, source);
    if (KeptChanged(kept_before, merged)) {
      kept_changed = on_kept_changed_;
    }
    if (auto put = store_.Put(merged); !put) {
      return put.error();
    }
  }
  if (kept_changed) {
    kept_changed(card.account_id);
  }
  return merged;
}

Roe<PeerCardRecord> PeerCards::AddAccountCard(const AccountCard& card, int64_t now_ms, const std::string& source) {
  if (auto checked = VerifyAccountCard(card, now_ms); !checked) {
    return checked.error();
  }
  std::function<void()> notify;
  std::function<void(const std::string&)> devices_added;
  std::function<void(const std::string&, const std::vector<std::string>&)> devices_removed;
  std::function<void(const std::string&)> kept_changed;
  std::vector<std::string> removed;
  PeerCardRecord merged;
  {
    std::lock_guard lock(mutex_);
    auto floor = store_.Floor(card.keys.account_id);
    if (!floor) {
      return floor.error();
    }
    if (card.issued_at < *floor) {
      return Error("account card: older than the newest this device knew for the account");
    }
    auto known = store_.Get(card.keys.account_id);
    if (!known) {
      return known.error();
    }
    const int64_t before = known.value() ? known.value()->issued_at : 0;
    const std::vector<std::string> listed_before = known.value() ? known.value()->devices : std::vector<std::string>{};
    const bool was_known = known.value().has_value();
    const std::optional<PeerCardRecord> kept_before = known.value();
    merged = MergeAccountCard(std::move(known.value()), card, source);
    if (KeptChanged(kept_before, merged)) {
      kept_changed = on_kept_changed_;
    }
    if (merged.issued_at > before) {
      notify = on_newer_card_;
    }
    const bool added = std::any_of(merged.devices.begin(), merged.devices.end(), [&](const std::string& device) {
      return std::find(listed_before.begin(), listed_before.end(), device) == listed_before.end();
    });
    if (was_known && added) {
      devices_added = on_devices_added_;
    }
    for (const std::string& device : listed_before) {
      if (std::find(merged.devices.begin(), merged.devices.end(), device) == merged.devices.end() &&
          std::find(removed.begin(), removed.end(), device) == removed.end()) {
        removed.push_back(device);
      }
    }
    if (!removed.empty()) {
      devices_removed = on_devices_removed_;
    }
    if (auto put = store_.Put(merged); !put) {
      return put.error();
    }
  }
  if (notify) {
    notify();
  }
  if (devices_added) {
    devices_added(card.keys.account_id);
  }
  if (devices_removed) {
    devices_removed(card.keys.account_id, removed);
  }
  if (kept_changed) {
    kept_changed(card.keys.account_id);
  }
  return merged;
}

Roe<std::optional<PeerCardRecord>> PeerCards::Get(const std::string& account_id) const {
  std::lock_guard lock(mutex_);
  return store_.Get(account_id);
}

Roe<std::vector<PeerCardRecord>> PeerCards::List() const {
  std::lock_guard lock(mutex_);
  return store_.List();
}

Roe<void> PeerCards::RaiseFloors(const std::vector<PeerCardFloor>& floors) {
  std::vector<PeerCardFloor> kept;
  for (const PeerCardFloor& floor : floors) {
    if (!floor.account_id.empty() && floor.issued_at > 0) {
      kept.push_back(floor);
    }
  }
  std::lock_guard lock(mutex_);
  return store_.RaiseFloors(kept);
}

Roe<int64_t> PeerCards::Floor(const std::string& account_id) const {
  std::lock_guard lock(mutex_);
  return store_.Floor(account_id);
}

Roe<std::vector<PeerCardFloor>> PeerCards::NewestKnown() const {
  std::lock_guard lock(mutex_);
  auto records = store_.List();
  if (!records) {
    return records.error();
  }
  auto floors = store_.Floors();
  if (!floors) {
    return floors.error();
  }
  std::map<std::string, int64_t> newest;
  for (const PeerCardRecord& record : *records) {
    if (record.issued_at > 0) {
      newest[record.keys.account_id] = record.issued_at;
    }
  }
  for (const PeerCardFloor& floor : *floors) {
    int64_t& kept = newest[floor.account_id];
    kept = std::max(kept, floor.issued_at);
  }
  std::vector<PeerCardFloor> out;
  for (const auto& [account_id, issued_at] : newest) {
    if (!account_id.empty()) {
      out.push_back({account_id, issued_at});
    }
  }
  return out;
}

void PeerCards::SetOnDevicesAdded(std::function<void(const std::string& account_id)> callback) {
  std::lock_guard lock(mutex_);
  on_devices_added_ = std::move(callback);
}

void PeerCards::SetOnDevicesRemoved(
    std::function<void(const std::string& account_id, const std::vector<std::string>& removed_device_ids)> callback) {
  std::lock_guard lock(mutex_);
  on_devices_removed_ = std::move(callback);
}

Roe<void> PeerCards::NoteDeviceProven(const std::string& account_id, const std::string& device, int64_t signed_at) {
  return KeepProven(account_id, device, [signed_at](const int64_t card_issued_at) {
    return signed_at < card_issued_at ? "device proof: signed before the newest kept card" : nullptr;
  });
}

Roe<void> PeerCards::NoteDeviceProvenForCard(const std::string& account_id, const std::string& device,
                                             int64_t card_issued_at) {
  return KeepProven(account_id, device, [card_issued_at](const int64_t kept_issued_at) {
    return card_issued_at < kept_issued_at   ? "device proof: names an older card than the newest kept"
           : card_issued_at > kept_issued_at ? "device proof: names a card not kept"
                                             : nullptr;
  });
}

Roe<void> PeerCards::KeepProven(const std::string& account_id, const std::string& device,
                                const std::function<const char*(int64_t card_issued_at)>& refusal) {
  std::function<void(const std::string&)> kept_changed;
  {
    std::lock_guard lock(mutex_);
    auto known = store_.Get(account_id);
    if (!known) {
      return known.error();
    }
    // A key card lists no device, and no card lists an empty one.
    if (!known.value() || std::find(known.value()->devices.begin(), known.value()->devices.end(), device) ==
                              known.value()->devices.end()) {
      return Error("device proof: the newest kept card does not list the device");
    }
    PeerCardRecord record = std::move(*known.value());
    if (const char* why = refusal(record.issued_at)) {
      return Error(why);
    }
    auto at = std::lower_bound(record.proven_devices.begin(), record.proven_devices.end(), device);
    if (at != record.proven_devices.end() && *at == device) {
      return {};
    }
    record.proven_devices.insert(at, device);
    if (auto put = store_.Put(record); !put) {
      return put.error();
    }
    kept_changed = on_kept_changed_;
  }
  if (kept_changed) {
    kept_changed(account_id);
  }
  return {};
}

void PeerCards::SetOnKeptChanged(std::function<void(const std::string& account_id)> callback) {
  std::lock_guard lock(mutex_);
  on_kept_changed_ = std::move(callback);
}

void PeerCards::SetOnNewerCard(std::function<void()> callback) {
  std::lock_guard lock(mutex_);
  on_newer_card_ = std::move(callback);
}

} // namespace pp::core
