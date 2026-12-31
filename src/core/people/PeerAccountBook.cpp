#include "core/people/PeerAccountBook.h"

#include "core/people/ContactIdentity.h"
#include "core/people/ContactTypes.h"
#include "core/directory/DirectoryWords.h"

#include "core/types/CommonNames.h"

#include <algorithm>
#include <utility>

namespace pp::core {

PeerAccountBook::PeerAccountBook(IContactBook& contacts) : contacts_(contacts) {
  redirectLogger("PeerAccountBook");
}

void PeerAccountBook::SetInUse(std::function<bool(const std::string& account)> in_use) {
  in_use_ = std::move(in_use);
}

bool PeerAccountBook::Learn(const std::string& account, const std::string& peer_id) {
  if (account.empty() || peer_id.empty() || !IsAccountIdentityValue(account)) {
    return false;
  }
  if (const auto kept = account_by_peer_id_.find(peer_id);
      kept != account_by_peer_id_.end() && kept->second != account) {
    Forget(peer_id);
  }
  auto [it, inserted] = learned_.try_emplace(account);
  Learned& learned = it->second;
  if (inserted) {
    learned.order = learn_order_.insert(learn_order_.end(), account);
  } else {
    learn_order_.splice(learn_order_.end(), learn_order_, learned.order);
  }
  std::vector<std::string>& peer_ids = learned.peer_ids;
  if (const auto found = std::find(peer_ids.begin(), peer_ids.end(), peer_id); found != peer_ids.end()) {
    peer_ids.erase(found);
  }
  peer_ids.push_back(peer_id);
  account_by_peer_id_[peer_id] = account;
  if (peer_ids.size() > kMaxPeerIdsPerAccount) {
    account_by_peer_id_.erase(peer_ids.front());
    peer_ids.erase(peer_ids.begin());
  }
  DropAccounts(account);
  return true;
}

void PeerAccountBook::Forget(const std::string& peer_id) {
  const auto kept = account_by_peer_id_.find(peer_id);
  if (kept == account_by_peer_id_.end()) {
    return;
  }
  const auto learned = learned_.find(kept->second);
  account_by_peer_id_.erase(kept);
  if (learned == learned_.end()) {
    return;
  }
  std::erase(learned->second.peer_ids, peer_id);
  if (learned->second.peer_ids.empty()) {
    learn_order_.erase(learned->second.order);
    learned_.erase(learned);
  }
}

void PeerAccountBook::DropAccounts(const std::string& just_learned) {
  for (auto it = learn_order_.begin(); learned_.size() > kMaxAccounts && it != learn_order_.end();) {
    if (*it == just_learned || (in_use_ && in_use_(*it))) {
      ++it;
      continue;
    }
    const auto learned = learned_.find(*it);
    for (const std::string& peer_id : learned->second.peer_ids) {
      account_by_peer_id_.erase(peer_id);
    }
    learned_.erase(learned);
    it = learn_order_.erase(it);
  }
}

Roe<std::optional<std::string>> PeerAccountBook::PeerIdForAccount(const std::string& account) const {
  if (account.empty() || !IsAccountIdentityValue(account)) {
    return std::optional<std::string>{};
  }
  if (const auto learned = learned_.find(account); learned != learned_.end() && !learned->second.peer_ids.empty()) {
    return std::optional<std::string>{learned->second.peer_ids.back()};
  }
  auto found = contacts_.FindByIdentity(account, ContactIdKind::Account);
  if (!found) {
    return found.error();
  }
  if (found->has_value()) {
    if (std::string peer_id = PeerIdFromContact(**found); !peer_id.empty()) {
      return std::optional<std::string>{std::move(peer_id)};
    }
  }
  return std::optional<std::string>{};
}

Roe<std::optional<std::string>> PeerAccountBook::AccountForPeerId(const std::string& peer_id,
                                                                  const std::vector<std::string>& candidates) const {
  if (peer_id.empty()) {
    return std::optional<std::string>{};
  }
  if (const auto it = account_by_peer_id_.find(peer_id); it != account_by_peer_id_.end()) {
    return std::optional<std::string>{it->second};
  }
  for (const std::string& candidate : candidates) {
    if (candidate.empty()) {
      continue;
    }
    auto found = contacts_.FindByIdentity(candidate, ContactIdKind::Account);
    if (!found) {
      return found.error();
    }
    if (found->has_value() && PeerIdFromContact(**found) == peer_id) {
      return std::optional<std::string>{candidate};
    }
  }
  // Any contact with this PeerId (or a /p2p/ PeerId in its multiaddrs).
  auto listed = contacts_.List();
  if (!listed) {
    return listed.error();
  }
  for (const Contact& contact : *listed) {
    if (PeerIdFromContact(contact) != peer_id) {
      continue;
    }
    if (auto account = ContactAccountId(contact); account && !account->empty()) {
      return std::optional<std::string>{*account};
    }
  }
  return std::optional<std::string>{};
}

} // namespace pp::core
