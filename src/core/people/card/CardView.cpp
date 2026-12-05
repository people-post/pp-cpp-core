#include "core/people/card/CardView.h"

#include <map>
#include <variant>

namespace pp::core {

namespace {

std::string FingerprintOrEmpty(const Roe<std::string>& fingerprint) {
  return fingerprint ? *fingerprint : std::string();
}

CardEntryView ViewOfEntry(const CardEntry& entry) {
  CardEntryView view;
  view.type = CardEntryType(entry);
  if (const auto* messaging = std::get_if<CardMessaging>(&entry)) {
    view.account_id = messaging->account_id;
    view.fingerprint = FingerprintOrEmpty(AccountIdFingerprint(messaging->account_id));
    for (const CardReach& hint : messaging->reach) {
      view.relays += hint.relay ? 1 : 0;
      view.node_relays += hint.node_relay ? 1 : 0;
      view.devices += hint.device ? 1 : 0;
    }
    // A reader keeps an account card only once its check passed (CardView.h).
    view.status = messaging->account_card ? CardEntryStatus::Verified : CardEntryStatus::Hint;
    if (messaging->account_card) {
      if (auto nickname = messaging->account_card->getString("nickname"); nickname && !nickname->empty()) {
        view.verified_nickname = *nickname;
      }
    }
  } else if (const auto* key = std::get_if<CardLedgerKey>(&entry)) {
    view.role = key->role;
    view.fingerprint = FingerprintOrEmpty(TypedKeyFingerprint(key->public_key));
    view.status = key->SignedByHolder() ? CardEntryStatus::Verified : CardEntryStatus::Unsigned;
  } else if (const auto* host = std::get_if<CardRelayHost>(&entry)) {
    view.peer_id = host->peer_id;
    view.bindings = host->bindings;
    view.fingerprint = FingerprintOrEmpty(TypedKeyFingerprint(host->signing_key));
    view.status = host->SignedByHolder() ? CardEntryStatus::Verified : CardEntryStatus::Unsigned;
  } else if (const auto* account = std::get_if<CardLedgerAccount>(&entry)) {
    view.network_id = account->network_id;
    view.account = account->account;
    view.status = CardEntryStatus::Hint;
  } else {
    const auto& other = std::get<CardOtherEntry>(entry);
    view.status = CardEntryStatus::Skipped;
    view.why = other.why;
    // Skipped, but a messaging entry still names its account: its fingerprint can be shown.
    if (const auto account_id = other.json.getString("account_id")) {
      view.fingerprint = FingerprintOrEmpty(AccountIdFingerprint(*account_id));
    }
  }
  return view;
}

} // namespace

CardView ViewOfCard(const CardRead& read) {
  // Entries as written: the kept ones fill the places the dropped ones do not hold, in order.
  std::map<size_t, CardEntryView> by_index;
  for (const CardDropped& dropped : read.dropped) {
    CardEntryView view;
    view.index = dropped.index;
    view.type = dropped.type;
    view.status = CardEntryStatus::Dropped;
    view.why = dropped.why;
    by_index.emplace(dropped.index, std::move(view));
  }
  size_t index = 0;
  for (const CardEntry& entry : read.card.entries) {
    while (by_index.contains(index)) {
      ++index;
    }
    CardEntryView view = ViewOfEntry(entry);
    view.index = index;
    by_index.emplace(index++, std::move(view));
  }

  CardView card;
  card.name = read.card.name;
  for (auto& [ignored, view] : by_index) {
    if (card.fingerprint.empty() && !view.fingerprint.empty()) {
      card.fingerprint = view.fingerprint;
    }
    if (!card.verified_name && view.verified_nickname) {
      card.verified_name = view.verified_nickname;
    }
    card.entries.push_back(std::move(view));
  }
  return card;
}

} // namespace pp::core
