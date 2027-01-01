#pragma once

#include "core/people/AccountCard.h"

#include "common/Error.h"
#include "common/Module.h"

#include <cstdint>
#include <functional>
#include <mutex>
#include <optional>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/** What this device knows about an account from the cards it has checked. */
struct PeerCardRecord {
  KeyCard keys;
  std::string nickname;
  /** The newest account card's; 0 while only a key card (the directory's, a first message's) is known. */
  int64_t issued_at = 0;
  /** The newest account card's devices (its PeerIds): the account's device list. */
  std::vector<std::string> devices;
  /** Where the newest information came from (directory, envelope, contact_card, device, locator). */
  std::string source;
  /** The newest signed account card as received, to pass on (a contact card); none while only key cards are known. */
  std::optional<AccountCard> newest_card;
  /**
   * The newest card's devices (PeerIds, sorted) that proved they are the account's (PeerCards::NoteDeviceProven): only
   * ever ones `devices` lists. A newer card that leaves a device out drops its proof.
   */
  std::vector<std::string> proven_devices;

  bool operator==(const PeerCardRecord&) const = default;
};

/**
 * Folds a checked key card into what is known: it fills the keys while no account card has been seen
 * (a signed, dated card outranks an undated key card).
 */
PeerCardRecord MergeKeyCard(std::optional<PeerCardRecord> known, const KeyCard& card, const std::string& source);
/**
 * Folds a checked account card in: the newest card (`issued_at`) is the account's word on its keys, nickname and device
 * list — an older one changes nothing. Of the devices proven, those the card still lists stay proven.
 */
PeerCardRecord MergeAccountCard(std::optional<PeerCardRecord> known, const AccountCard& card,
                                const std::string& source);

/**
 * The newest account card this device knew for an account, by issue time only: kept in the account locker so
 * a restored device, which keeps no cards, still refuses an older card than it had seen (one listing a device
 * since taken out).
 */
struct PeerCardFloor {
  std::string account_id;
  int64_t issued_at = 0;

  bool operator==(const PeerCardFloor&) const = default;
};

/** The account's relays, preferred first, as its newest kept card says; empty while only key cards are known. */
std::vector<AccountCardRelay> KeptRelays(const PeerCardRecord& record);
/** The account's initiation floor as its newest kept card says; none while only key cards are known. */
std::optional<int64_t> KeptInitiationFloor(const PeerCardRecord& record);

/** What a message carries for a kept account: its newest account card, else its key card. */
Object CarriedCardJson(const PeerCardRecord& record);

/** A kept record as stored (its JSON form); `PeerCardRecordFromJson` reads it back. */
Object PeerCardRecordToJson(const PeerCardRecord& record);
Roe<PeerCardRecord> PeerCardRecordFromJson(const Object& json);

/**
 * Where a device keeps peers' cards: one record per account, and the floors restored from the account locker. The rows
 * only — what a card may change is PeerCards'. The app's storage keeps them (`peer_cards`; public material, plaintext
 * like contacts.json); tests use an in-memory one.
 */
class IPeerCardStore {
public:
  virtual ~IPeerCardStore() = default;

  virtual Roe<std::optional<PeerCardRecord>> Get(const std::string& account_id) const = 0;
  virtual Roe<std::vector<PeerCardRecord>> List() const = 0;
  virtual Roe<void> Put(const PeerCardRecord& record) = 0;
  /** An account's floor (0 when none). */
  virtual Roe<int64_t> Floor(const std::string& account_id) const = 0;
  /** Raises each floor to at least its issue time (a lower one changes nothing). */
  virtual Roe<void> RaiseFloors(const std::vector<PeerCardFloor>& floors) = 0;
  virtual Roe<std::vector<PeerCardFloor>> Floors() const = 0;
};

/**
 * Peers' cards as this device knows them: every card is checked before it is kept, the newest account card is the
 * account's word, and one older than a restored floor is refused. Thread-safe: a card's read-then-write is whole.
 */
class PeerCards : public Module {
public:
  /** `store` keeps the rows (and must outlive this). */
  explicit PeerCards(IPeerCardStore& store);

  Roe<PeerCardRecord> AddKeyCard(const KeyCard& card, const std::string& source);
  Roe<PeerCardRecord> AddAccountCard(const AccountCard& card, int64_t now_ms, const std::string& source);
  Roe<std::optional<PeerCardRecord>> Get(const std::string& account_id) const;
  Roe<std::vector<PeerCardRecord>> List() const;

  /**
   * Floors restored from the account locker: from now on an account card older than its floor is refused
   * (AddAccountCard), and a carried one does not speak for its sender (Floor). A lower floor changes nothing.
   */
  Roe<void> RaiseFloors(const std::vector<PeerCardFloor>& floors);
  /** The issue time an account card of `account_id` must reach: its restored floor, else 0. */
  Roe<int64_t> Floor(const std::string& account_id) const;
  /** Per account, the newest issue time known — a kept account card's, or a floor's — for the account locker. */
  Roe<std::vector<PeerCardFloor>> NewestKnown() const;
  /** Called (outside the lock) when an account's newest card got newer: the account locker keeps its floor. */
  void SetOnNewerCard(std::function<void()> callback);
  /**
   * Called (outside the lock) with the account when its newest card lists a device the one kept before did not (a
   * device it linked since): what was sent to its devices before, its grant among them, never reached that one.
   */
  void SetOnDevicesAdded(std::function<void(const std::string& account_id)> callback);
  /**
   * Called (outside the lock, after SetOnDevicesAdded's) with the account and the devices (PeerIds, as the card listed
   * them) when its newest card no longer lists devices the one kept before did (a device taken out since): what is
   * shared with the account's devices, a live call's key among it, is still known to them. Our own account too: its
   * cards are kept here as everyone's. Never for a card older than the kept one or one that does not verify.
   */
  void SetOnDevicesRemoved(
      std::function<void(const std::string& account_id, const std::vector<std::string>& removed_device_ids)> callback);
  /**
   * Called (outside the lock, after the device hooks) with the account when a card kept for it changed what this device
   * keeps of it: its keys, nickname, issue time, devices or newest card, the first card for an account too; and when a
   * device is newly proven (NoteDeviceProven). Not when a card only came another way (`source` alone), not for a card
   * older than the kept one or one that does not verify, and never when the kept cards are only read. It runs on the
   * thread that kept the card, and cards are kept from several (a carried card's, a directory answer's), so a listener
   * posts.
   */
  void SetOnKeptChanged(std::function<void(const std::string& account_id)> callback);
  /**
   * Keeps `device` as proven for `account_id`: the caller has checked that the device's own key signed, at
   * `signed_at`, that it is this account's device (this class cannot). Refused, keeping nothing, unless the newest kept
   * account card lists the device ("does not list the device") and `signed_at` >= that card's `issued_at`, strictly:
   * equal proves, one less does not, with no allowance for clocks ("signed before the newest kept card"). A device
   * already proven changes nothing. `signed_at` is not kept. A change is told as any keep (SetOnKeptChanged).
   *
   * This compares the proving device's clock with the issuing device's. It stays for a proof that names no card;
   * NoteDeviceProvenForCard is for one that does.
   */
  Roe<void> NoteDeviceProven(const std::string& account_id, const std::string& device, int64_t signed_at);
  /**
   * NoteDeviceProven for a proof that names the card it proves under: `card_issued_at` is the `issued_at` of the card
   * the device signed it is on (the caller has checked the device's own key signed that). It proves only when it
   * names the newest kept card, exactly. A proof naming an older card is refused ("names an older card"), and so is
   * one naming a card not kept yet ("names a card not kept"). The two need no telling apart: a caller learns of a newer
   * card from the version the proof names and gets it from the device or the directory; once it is kept, the device's
   * next proof counts. No clock is compared: both numbers are the card's. Otherwise as NoteDeviceProven.
   */
  Roe<void> NoteDeviceProvenForCard(const std::string& account_id, const std::string& device, int64_t card_issued_at);

private:
  /** NoteDeviceProven's body; `refusal` names why a proof does not prove the newest kept card (issued at its argument). */
  Roe<void> KeepProven(const std::string& account_id, const std::string& device,
                       const std::function<const char*(int64_t card_issued_at)>& refusal);

  IPeerCardStore& store_;
  mutable std::mutex mutex_;
  std::function<void()> on_newer_card_;
  std::function<void(const std::string&)> on_devices_added_;
  std::function<void(const std::string&, const std::vector<std::string>&)> on_devices_removed_;
  std::function<void(const std::string&)> on_kept_changed_;
};

} // namespace pp::core
