#pragma once

#include "core/crypto/RelayId.h"
#include "core/net/certificate/NodeRelayRecords.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {

/** One mark: the newest `issued_at` seen of a relay's offer to `who`. */
struct RelayOfferMark {
  RelayId relay_id;
  RelayOfferWho who = RelayOfferWho::Friends;
  /** Unix ms, as the owner signed it. */
  int64_t issued_at = 0;

  bool operator==(const RelayOfferMark&) const = default;
};

/**
 * The newest `issued_at` this app has seen of each relay's offer, per `who` (pp-specs NODE_RELAY_RECORDS.md § Giving a
 * relay its offer): an owner's newer offer replaces its older one, so an offer older than one seen is not the owner's
 * present terms. ReadRelayOffersAnswer takes no offer older than its mark (RelayOffersAnswer::older_than_seen) and
 * moves the marks to the offers it took; only an offer that verified under the owner's key, dated no more than the
 * relay's 5 minutes ahead of this app's clock (kRelayInviteClockSkewMs, as a relay takes one), moves one. An app that
 * never saw the newer offer has no mark to go by.
 *
 * Kept in the profile (`relay_offer_marks.json`, schema 1), at most kMaxMarks: past that, the one noted longest ago
 * goes, where reading a relay's offer again notes its mark. Any thread.
 */
class RelayOfferMarks {
public:
  /** `profile_data_dir` empty: kept in memory only. `now_ms` (Unix ms) none: the wall clock. */
  explicit RelayOfferMarks(std::string profile_data_dir, std::function<int64_t()> now_ms = {});

  /** Reads the kept marks (none kept, or a file not readable: none). A newer app's file is kept and not written. */
  void Load();

  /** The newest `issued_at` seen of `relay_id`'s offer to `who`; none when none was seen. */
  std::optional<int64_t> Newest(const RelayId& relay_id, RelayOfferWho who) const;
  /**
   * Moves the marks up to `offers`' `issued_at` (offers that verified); saves when one moved. An offer at its mark
   * notes it again (kept in memory, written with the next save); an older one, or one dated more than
   * kRelayInviteClockSkewMs ahead of now, changes nothing.
   */
  void Note(const std::vector<RelayOffer>& offers);
  std::vector<RelayOfferMark> Marks() const;

  static constexpr size_t kMaxMarks = 512;

private:
  void SaveLocked() const;

  std::string profile_data_dir_;
  std::function<int64_t()> now_ms_;
  mutable std::mutex mu_;
  /** The one noted longest ago first. */
  std::vector<RelayOfferMark> marks_;
  bool newer_file_ = false;
};

/** The file's text for `marks` (and back): tests and the store. */
std::string RelayOfferMarksToJson(const std::vector<RelayOfferMark>& marks);
std::optional<std::vector<RelayOfferMark>> RelayOfferMarksFromJson(const std::string& text);

} // namespace pp::core
