#include "core/net/RelayOfferMarks.h"

#include "core/base/BoundedRead.h"
#include "core/types/PlatformLimits.h"

#include "common/AtomicFileWrite.h"
#include "common/Logger.h"
#include "common/Utilities.h"
#include "common/ValueJson.h"
#include "core/types/CommonNames.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <utility>

namespace pp::core {

namespace {

constexpr int64_t kFileVersion = 1;

std::filesystem::path FilePath(const std::string& profile_data_dir) {
  return std::filesystem::path(profile_data_dir) / "relay_offer_marks.json";
}

std::optional<RelayOfferWho> WhoOfName(const std::string_view name) {
  for (const RelayOfferWho who : {RelayOfferWho::Friends, RelayOfferWho::Anyone}) {
    if (name == RelayOfferWhoName(who)) {
      return who;
    }
  }
  return std::nullopt;
}

} // namespace

RelayOfferMarks::RelayOfferMarks(std::string profile_data_dir, std::function<int64_t()> now_ms)
    : profile_data_dir_(std::move(profile_data_dir)), now_ms_(std::move(now_ms)) {}

void RelayOfferMarks::Load() {
  std::lock_guard lock(mu_);
  marks_.clear();
  newer_file_ = false;
  if (profile_data_dir_.empty()) {
    return;
  }
  std::ifstream in(FilePath(profile_data_dir_));
  if (!in) {
    return;
  }
  const auto text = ReadBounded(in, kMaxProfileJsonFileBytes);
  if (auto kept = text ? RelayOfferMarksFromJson(*text) : std::nullopt) {
    marks_ = std::move(*kept);
    return;
  }
  const auto root = text ? TryParseObject(*text) : std::nullopt;
  newer_file_ = root && root->getIf<int64_t>("schema_version").value_or(0) > kFileVersion;
  logging::getLogger("RelayOfferMarks").error
      << "relay_offer_marks.json refused (" << (newer_file_ ? "a newer schema_version: kept as it is" : "not readable")
      << "); none held";
}

std::optional<int64_t> RelayOfferMarks::Newest(const RelayId& relay_id, const RelayOfferWho who) const {
  std::lock_guard lock(mu_);
  for (const RelayOfferMark& mark : marks_) {
    if (mark.relay_id == relay_id && mark.who == who) {
      return mark.issued_at;
    }
  }
  return std::nullopt;
}

void RelayOfferMarks::Note(const std::vector<RelayOffer>& offers) {
  const int64_t now = now_ms_ ? now_ms_() : util::NowUnixMs();
  std::lock_guard lock(mu_);
  bool moved = false;
  for (const RelayOffer& offer : offers) {
    if (offer.issued_at > now + kRelayInviteClockSkewMs) {
      continue; // dated further ahead than a relay takes one: it would hold the mark above the owner's later offers
    }
    const auto it = std::find_if(marks_.begin(), marks_.end(), [&offer](const RelayOfferMark& mark) {
      return mark.relay_id == offer.relay_id && mark.who == offer.who;
    });
    if (it != marks_.end() && it->issued_at > offer.issued_at) {
      continue; // an older offer moves nothing
    }
    // The same offer read again confirms its mark: it counts as noted now (in memory, written with the next save).
    const bool raises = it == marks_.end() || offer.issued_at > it->issued_at;
    if (it != marks_.end()) {
      marks_.erase(it);
    }
    if (marks_.size() >= kMaxMarks) {
      marks_.erase(marks_.begin());
    }
    marks_.push_back(RelayOfferMark{.relay_id = offer.relay_id, .who = offer.who, .issued_at = offer.issued_at});
    moved = moved || raises;
  }
  if (moved) {
    SaveLocked();
  }
}

std::vector<RelayOfferMark> RelayOfferMarks::Marks() const {
  std::lock_guard lock(mu_);
  return marks_;
}

void RelayOfferMarks::SaveLocked() const {
  if (profile_data_dir_.empty() || newer_file_) {
    return;
  }
  std::error_code ec;
  std::filesystem::create_directories(profile_data_dir_, ec);
  if (auto written = AtomicFileWrite::Write(FilePath(profile_data_dir_).string(), RelayOfferMarksToJson(marks_));
      !written) {
    logging::getLogger("RelayOfferMarks").error << "relay_offer_marks.json not written: " << written.error().message;
  }
}

std::string RelayOfferMarksToJson(const std::vector<RelayOfferMark>& marks) {
  Object root;
  root.set("schema_version", kFileVersion);
  std::vector<Value> items;
  items.reserve(marks.size());
  for (const RelayOfferMark& mark : marks) {
    Object item;
    item.set("relay_id", mark.relay_id.ToString());
    item.set("who", std::string(RelayOfferWhoName(mark.who)));
    item.set("issued_at", mark.issued_at);
    items.push_back(ObjectValue(std::move(item)));
  }
  root.set("marks", makeArray(std::move(items)));
  return DumpJson(root);
}

std::optional<std::vector<RelayOfferMark>> RelayOfferMarksFromJson(const std::string& text) {
  const auto root = TryParseObject(text);
  if (!root || root->getIf<int64_t>("schema_version").value_or(0) != kFileVersion) {
    return std::nullopt;
  }
  const Array* items = root->getArray("marks");
  if (items == nullptr) {
    return std::nullopt;
  }
  std::vector<RelayOfferMark> marks;
  for (const Value& value : items->elements) {
    const Object* item = asObject(value);
    if (item == nullptr || marks.size() >= RelayOfferMarks::kMaxMarks) {
      continue;
    }
    const auto relay_id = RelayId::Parse(item->getString("relay_id").value_or(""));
    const auto who = WhoOfName(item->getString("who").value_or(""));
    const auto issued_at = item->getIf<int64_t>("issued_at");
    if (!relay_id || !who || !issued_at || std::any_of(marks.begin(), marks.end(), [&](const RelayOfferMark& m) {
          return m.relay_id == *relay_id && m.who == *who;
        })) {
      continue;
    }
    marks.push_back(RelayOfferMark{.relay_id = *relay_id, .who = *who, .issued_at = *issued_at});
  }
  return marks;
}

} // namespace pp::core
