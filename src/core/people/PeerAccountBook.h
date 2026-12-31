#pragma once

#include "common/Error.h"
#include "common/Module.h"
#include "core/people/IContactBook.h"

#include <cstddef>
#include <functional>
#include <list>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Mesh PeerId ↔ account: what a peer's invite / accept told us, in memory only, with the contacts as the fallback.
 * Contacts often lack the PeerId — a non-contact call participant is known through the book only. Nothing learned is
 * written to a contact. Not thread-safe: one owner thread (calls owner).
 *
 * Bounds: each account keeps its last kMaxPeerIdsPerAccount PeerIds learned (the oldest goes), and the book keeps
 * kMaxAccounts accounts. When it holds more, it drops accounts from the least recently learned on, skipping every
 * account the in-use predicate (SetInUse) answers true for and the account just learned; when every other account is
 * in use, it holds more than kMaxAccounts until one is not. So the book grows past kMaxAccounts only by the accounts
 * its owner answers are in use, and the owner keeps that set bounded. A book with no predicate drops any account in
 * that order, one a running call still reads among them. The reverse lookup (AccountForPeerId) follows the same
 * bounds: a PeerId is answered only while its account keeps it.
 */
class PeerAccountBook : public Module {
public:
  /** PeerIds kept per account; learning one more drops that account's oldest. */
  static constexpr std::size_t kMaxPeerIdsPerAccount = 5;
  /** Accounts kept before the least recently learned that is not in use goes. */
  static constexpr std::size_t kMaxAccounts = 1024;

  explicit PeerAccountBook(IContactBook& contacts);

  /**
   * Whether `account` is one a running call still reads: such an account is never dropped. The predicate runs inside
   * Learn, on Learn's thread, asked from the least recently learned account on until one is not in use; it must not
   * call the book.
   */
  void SetInUse(std::function<bool(const std::string& account)> in_use);

  /**
   * `account` announced `peer_id`: kept as the account's newest PeerId. A PeerId kept for another account leaves
   * that account (the last word wins). false when either is empty or `account` is not an account identity.
   */
  bool Learn(const std::string& account, const std::string& peer_id);
  /** The PeerId for `account` — the last one learned first, then its contact; nullopt when unknown. */
  Roe<std::optional<std::string>> PeerIdForAccount(const std::string& account) const;
  /**
   * The account behind `peer_id`: learned first, then the `candidates` (e.g. a call's participants)
   * whose contact carries it, then any contact that does.
   */
  Roe<std::optional<std::string>> AccountForPeerId(const std::string& peer_id,
                                                   const std::vector<std::string>& candidates) const;

private:
  struct Learned {
    /** Oldest first; the last is the newest. */
    std::vector<std::string> peer_ids;
    /** This account's place in learn_order_. */
    std::list<std::string>::iterator order;
  };

  void Forget(const std::string& peer_id);
  void DropAccounts(const std::string& just_learned);

  IContactBook& contacts_;
  std::function<bool(const std::string&)> in_use_;
  std::unordered_map<std::string, Learned> learned_;
  /** Accounts, least recently learned first. */
  std::list<std::string> learn_order_;
  std::unordered_map<std::string, std::string> account_by_peer_id_;
};

} // namespace pp::core
