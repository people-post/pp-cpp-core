#pragma once

#include "core/people/card/Card.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

/**
 * What a screen shows of a card read (pp-specs contracts/sharing/CARD.md): every entry as written, each with how far
 * the reader could check it, and the card's name beside the name its verified account card gives. Data, not text: each
 * app words and translates it (the app's card preview, a ledger app's key cards, the ledger's client on the command
 * line), so they say the same things about the same card.
 */
namespace pp::core {

/** How far an entry checked out, from the reader's point of view. */
enum class CardEntryStatus {
  /** Its own check passed: a key signed by itself, a `messaging` entry whose account card verifies. */
  Verified,
  /** Read, but nothing in the card proves it: a `messaging` entry without its account card (the app fetches one), a
     ledger account (looked up on its network before use). */
  Hint,
  /** A key from an earlier format, which its holder did not sign: usable only after its fingerprint is compared. */
  Unsigned,
  /** Not read by this reader (an unknown type or role, or one it cannot check), and kept on saving. */
  Skipped,
  /** Left out: its check failed. `why` says which. */
  Dropped,
};

/** One entry as a screen shows it. Only the fields of its type are set. */
struct CardEntryView {
  /** Its place in the card as written, from 0 (dropped entries keep theirs). */
  size_t index = 0;
  /** `messaging`, `ledger-key`, `relay-host`, `ledger-account`, or the unknown type as written. */
  std::string type;
  CardEntryStatus status = CardEntryStatus::Hint;
  /** Skipped or Dropped: the reader's reason (its words, for a detail line or a log). */
  std::string why;
  /** What people compare (KeyFingerprint): the Account ID's, the key's, the relay's signing key's. */
  std::string fingerprint;

  /** `messaging`. */
  std::string account_id;
  /** `messaging`: the verified account card's nickname (Verified only). */
  std::optional<std::string> verified_nickname;
  size_t relays = 0;
  size_t node_relays = 0;
  size_t devices = 0;

  /** `ledger-key`. */
  std::string role;

  /** `relay-host`. */
  std::string peer_id;
  std::vector<std::string> bindings;

  /** `ledger-account`. */
  std::string network_id;
  uint64_t account = 0;

  bool operator==(const CardEntryView&) const = default;
};

struct CardView {
  /** The card's name: the holder's word, a hint (empty for an earlier file that had none). */
  std::string name;
  /** The first verified `messaging` entry's account card nickname: the name to show once there is one. */
  std::optional<std::string> verified_name;
  /** The card's first fingerprint (its first entry that has one, as written): the one to put beside the name. */
  std::string fingerprint;
  /** Every entry as written, the dropped ones too, in their order. */
  std::vector<CardEntryView> entries;

  bool operator==(const CardView&) const = default;
};

/**
 * The view of a card read by ReadCardFile, ReadCardFileChecked or FindCardText. A `messaging` entry carrying an account
 * card is Verified: a reader keeps one only once its check passed (ReadCardFile with a check), else it skips the entry.
 */
CardView ViewOfCard(const CardRead& read);

} // namespace pp::core
