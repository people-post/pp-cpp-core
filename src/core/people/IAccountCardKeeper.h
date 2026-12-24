#pragma once

#include "core/people/AccountCard.h"
#include "core/people/PeerCards.h"

#include "common/Error.h"

#include <cstdint>
#include <optional>
#include <string>

namespace pp::core {

/**
 * The source our own card is kept under when it came back from our relays' directories (OwnCards' recovery): checked
 * by OwnCards against our own account keys first, so it passes the own-account guard.
 */
inline constexpr const char kOwnCardRecoveredSource[] = "recovered";

/**
 * The account cards this device keeps, as OwnCards reads and adds to them: its port for our own card, from our devices
 * or got back from our relays. Adding is more than PeerCards' check and store: the keeper also refuses our own
 * account's card from anyone but us (the own-account guard) and puts the card's keys into the key stores, so they
 * resolve at once. The directory's client fills it (AccountKeyResolver), which people does not name.
 */
class IAccountCardKeeper {
public:
  virtual ~IAccountCardKeeper() = default;
  /** What is kept for `account_id` (no lookup). */
  virtual Roe<std::optional<PeerCardRecord>> Kept(const std::string& account_id) = 0;
  /** The issue time an account card of `account_id` must reach (0 when none; unreadable: none does). */
  virtual int64_t CardFloor(const std::string& account_id) = 0;
  /** Keeps an account card that came another way (a device of ours, our relays, a contact). */
  virtual Roe<PeerCardRecord> AddAccountCard(const AccountCard& card, int64_t now_ms, const std::string& source) = 0;
};

} // namespace pp::core
