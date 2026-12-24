#include "core/people/DirectoryShadowCache.h"

#include "core/people/ContactIdentity.h"
#include "common/runtime/AppRuntime.h"
#include "common/Logger.h"
#include "core/types/CommonNames.h"
#include "common/LogText.h"

namespace pp::core {

namespace {

std::string AccountKeyFromHit(const DirectoryHit& hit) {
  if (auto account = PrimaryAccountIdFromHit(hit)) {
    return *account;
  }
  return {};
}

void IndexHit(std::unordered_map<std::string, DirectoryHit>& by_id, const DirectoryHit& hit) {
  if (const std::string account = AccountKeyFromHit(hit); !account.empty()) {
    by_id[account] = hit;
  }
}

} // namespace

DirectoryShadowCache::DirectoryShadowCache(IPeopleDirectory& directory) : directory_(directory) {}

void DirectoryShadowCache::SetOnUpdated(std::function<void()> callback) {
  std::lock_guard lock(mutex_);
  on_updated_ = std::move(callback);
}

void DirectoryShadowCache::SetOnHitCached(std::function<void(const DirectoryHit&)> callback) {
  std::lock_guard lock(mutex_);
  on_hit_cached_ = std::move(callback);
}

std::optional<DirectoryHit> DirectoryShadowCache::Get(const std::string& identity) const {
  if (identity.empty()) {
    return std::nullopt;
  }
  std::lock_guard lock(mutex_);
  const auto it = by_id_.find(identity);
  if (it == by_id_.end()) {
    return std::nullopt;
  }
  return it->second;
}

void DirectoryShadowCache::Remove(const std::string& identity) {
  std::lock_guard lock(mutex_);
  const auto it = by_id_.find(identity);
  if (it == by_id_.end()) {
    return;
  }
  const DirectoryHit hit = it->second; // a copy: erasing the first key invalidates `it`
  for (const std::string& key : {AccountKeyFromHit(hit), identity}) {
    by_id_.erase(key);
  }
}

void DirectoryShadowCache::Clear() {
  std::lock_guard lock(mutex_);
  by_id_.clear();
}

void DirectoryShadowCache::Put(const DirectoryHit& hit) {
  std::function<void()> notify;
  std::function<void(const DirectoryHit&)> on_hit;
  DirectoryHit cached = hit;
  {
    std::lock_guard lock(mutex_);
    IndexHit(by_id_, hit);
    notify = on_updated_;
    on_hit = on_hit_cached_;
  }
  if (on_hit) {
    on_hit(cached);
  }
  if (notify) {
    notify();
  }
}

void DirectoryShadowCache::EnsureLookup(const std::string& identity) {
  if (!IsAccountIdentityValue(identity)) {
    return; // the directory is keyed by Account ID only
  }
  {
    std::lock_guard lock(mutex_);
    if (by_id_.count(identity) || inflight_.count(identity)) {
      return;
    }
    inflight_.insert(identity);
  }

  AppRuntime::PostWorkerAndReplyOnUI<Roe<DirectoryHit>>(
      WorkerLane::Normal, [this, identity]() { return directory_.LookupByAccount(identity); },
      [this, identity](Roe<DirectoryHit> result) {
        std::function<void()> notify;
        std::function<void(const DirectoryHit&)> on_hit;
        std::optional<DirectoryHit> cached;
        {
          std::lock_guard lock(mutex_);
          inflight_.erase(identity);
          if (!result) {
            // Until now a failed lookup left no trace: the chat kept showing a bare id and nothing said why.
            logging::getLogger("DirectoryShadow").warning
                << "directory lookup failed (account " << logging::LogId(identity) << "): " << result.error().message;
          }
          if (result) {
            DirectoryHit hit = *result;
            bool has_account = false;
            for (const ContactId& id : hit.ids) {
              if (id.kind == ContactIdKind::Account && id.value == identity) {
                has_account = true;
                break;
              }
            }
            if (!has_account) {
              hit.ids.push_back({ContactIdKind::Account, identity, true});
            }
            if (!hit.account_id || hit.account_id->empty()) {
              hit.account_id = identity;
            }
            IndexHit(by_id_, hit);
            cached = hit;
            notify = on_updated_;
            on_hit = on_hit_cached_;
          }
        }
        if (cached && on_hit) {
          on_hit(*cached);
        }
        if (notify) {
          notify();
        }
      });
}

} // namespace pp::core
