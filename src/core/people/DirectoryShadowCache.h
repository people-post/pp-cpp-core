#pragma once

#include "core/directory/IPeopleDirectory.h"
#include "core/directory/MeshDirectoryAsPeople.h"
#include "core/people/ContactTypes.h"

#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>

namespace pp::core {

/** In-memory directory nicknames for stranger peers (no disk write). */
class DirectoryShadowCache {
public:
  explicit DirectoryShadowCache(IPeopleDirectory& directory);
  /** Deprecated: pass an IPeopleDirectory. Goes at pp-cpp-core's next major. */
  template <MeshOnlyDirectoryClient Client>
  explicit DirectoryShadowCache(Client& directory)
      : adapted_(std::make_unique<MeshDirectoryAsPeople>(directory)), directory_(*adapted_) {}

  void SetOnUpdated(std::function<void()> callback);
  /** Fired when a hit is cached (lookup or Put) — used to refresh initiation floors. */
  void SetOnHitCached(std::function<void(const DirectoryHit&)> callback);

  /** Lookup by Account ID. */
  std::optional<DirectoryHit> Get(const std::string& identity) const;

  /**
   * Cache hit returns immediately. Otherwise schedules directory lookup on IO and refreshes UI.
   * By Account ID (LookupByAccount); any other identity is not looked up.
   */
  void EnsureLookup(const std::string& identity);

  void Put(const DirectoryHit& hit);
  /** Drops the entry for `identity` (an Account ID). */
  void Remove(const std::string& identity);
  /** Drops every cached hit. */
  void Clear();

private:
  std::unique_ptr<IPeopleDirectory> adapted_;
  IPeopleDirectory& directory_;
  mutable std::mutex mutex_;
  std::unordered_map<std::string, DirectoryHit> by_id_;
  std::unordered_set<std::string> inflight_;
  std::function<void()> on_updated_;
  std::function<void(const DirectoryHit&)> on_hit_cached_;
};

} // namespace pp::core
