#pragma once

#include "core/people/types/KeyCard.h"
#include "core/people/IAccountCardKeeper.h"
// Until core's next major (DG008): code that got the resolver through this header still gets it.
#include "core/people/AccountKeyResolver.h"
#include "core/people/AccountCard.h"
#include "core/people/internal/AmpRelays.h"
#include "core/people/IdentityStore.h"

#include "common/Error.h"
#include "common/Module.h"
#include "core/error/AppError.h"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <utility>
#include <optional>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/** What a device that its account's newest list leaves out is told. */
inline constexpr const char kSignedOutMessage[] =
    "This device was signed out of your account. Link it again from your main device to use it.";
/** A send refused because this device is signed out: kSignedOutMessage with its words for the person. */
inline Error SignedOutSendError() {
  return AppError::Auth(Err::Auth::DeviceSignedOut, kSignedOutMessage);
}
/** A linked device whose kept card does not verify (stepped up on disk): the main device's newer card comes first. */
inline constexpr const char kAwaitingMainCardMessage[] = "account card: waiting for the main device's card";
/** A device that holds no card of its account (and starts none): it is getting it back from our relays. */
inline constexpr const char kAwaitingOwnCardMessage[] = "Getting your device list…";
/** Every relay asked answered and none keeps a card of ours: the person decides whether to start a new list (StartFreshList). */
inline constexpr const char kNoOwnCardMessage[] = "Your device list was not found";

/** Where a device that holds no card of its own stands in getting it back (OwnDeviceList::recovery). */
enum class OwnCardRecovery {
  None,     // a card is kept, or one is being started (`card_intent`)
  Getting,  // asking our relays (or waiting to ask again: none answered)
  NotFound, // every relay that answered keeps none: the person is asked
};

/** What our relays' directories answered for our own account (OwnCards::OwnCardLookup). */
struct OwnCardAnswers {
  /** The account cards served for our account, as served: unchecked. */
  std::vector<Object> cards;
  /** The relays that answered — with a card, or that they keep none. 0: none reached (offline). */
  size_t answered = 0;
  /**
   * The relays asked that did not answer. Only when every relay asked answered and none kept our card is the person
   * asked to start a new list (it signs out the account's other devices); otherwise asked again later.
   */
  size_t unreached = 0;
};

/**
 * Our newest card among `answers`: one carrying our Account ID and account keys (`identity`'s), signed by our account
 * key and verifying at `now_ms`; anything else is refused (`warn`, when set, says why). nullopt when none is ours.
 */
std::optional<AccountCard> OwnCardAmong(const LocalIdentity& identity, const OwnCardAnswers& answers, int64_t now_ms,
                                        const std::function<void(const std::string&)>& warn = {});

/** The account's devices as this device knows them: the newest card's list; its first is the master. */
struct OwnDeviceList {
  std::vector<AccountCardDevice> devices;
  std::string self_peer_id;
  /** The newest list leaves this device out (and it is not joining or starting a fresh list). */
  bool signed_out = false;
  /** No card of ours is kept: where getting it back stands. */
  OwnCardRecovery recovery = OwnCardRecovery::None;
};

/**
 * This account's own cards: the key card, and the account card — the account's device list, kept with the other
 * accounts' cards. The newest card wins (no union). Its first device is the **master**: only it changes the list —
 * takes a device out, hands the role on. Any listed device re-issues the card to bring its own entry, the nickname or
 * the initiation floor up to date, the list otherwise as it is; a linked device appends itself once (`card_intent`
 * join), a restored one starts a fresh list holding only itself (`fresh`) — as a new account does. The relay list is
 * the master's: the relays it registers on (SetRelays); the other devices keep the newest card's. A device the newest
 * list leaves out is signed out: it issues nothing.
 *
 * Our newest card is kept twice: beside the identity (IdentityStore::OwnCard, which a reset of the chat store leaves)
 * and in the chat store's `peer_cards` with everyone else's; each read brings the older copy up to the newer. A device
 * that holds neither and has no `card_intent` starts no list: it gets its card back from our relays' directories
 * (SetOwnCardLookup), checked against our account key, and asks the person only when every relay that answered keeps
 * none (StartFreshList). Thread-safe.
 */
class OwnCards : public Module {
public:
  OwnCards(IdentityStore& identity, IAccountCardKeeper& cards);
  ~OwnCards() override;
  OwnCards(const OwnCards&) = delete;
  OwnCards& operator=(const OwnCards&) = delete;

  Roe<KeyCard> Keys();
  /**
   * The account card: the newest this device knows, re-issued when this device's entry or the nickname changed (or to
   * join / start fresh, per `card_intent`). An error (kSignedOutMessage) when this device is signed out, and
   * (kAwaitingMainCardMessage) on a linked device whose kept card does not verify (stepped by profile.db 7 → 8) while
   * our relays are asked for a newer one; once every relay answered without one, the same list is re-issued here with
   * this device's relays (keeping the card signed is any listed device's). With no card kept and no intent to start
   * one, nothing is issued: it asks our relays for our card (at most once per backoff) and says
   * kAwaitingOwnCardMessage, or kNoOwnCardMessage once every relay that answered keeps none.
   */
  Roe<AccountCard> Card(int64_t now_ms);
  /**
   * The person chose to start a new device list (Me → My devices, while no card of ours is found): this device's next
   * card holds only itself, as the master — the account's other devices are signed out. Refused while a card of ours
   * is kept.
   */
  Roe<AccountCard> StartFreshList(int64_t now_ms);
  /**
   * The network came back, or the app came to the front: a device still without its card asks our relays again now,
   * not after its backoff (also after NotFound: a relay that was down may have it). Nothing otherwise.
   */
  void RetryRecovery(int64_t now_ms);
  /**
   * Brings the two copies of our newest card together (the identity's, the chat store's) without issuing one: after a
   * reset of the chat store, our card is back in `peer_cards` for everything else that reads cards.
   */
  void Reconcile(int64_t now_ms);
  /**
   * A card of our own account from a sibling (the link bundle, a sibling's notice): checked and kept; the newest
   * wins. The nickname is the account's: the newest card's becomes this device's too. Not an error when it leaves
   * this device out (see SignedOut).
   */
  Roe<AccountCard> Learn(const AccountCard& card, int64_t now_ms);
  /** The account's devices as this device knows them. */
  Roe<OwnDeviceList> Devices();
  /** The newest list leaves this device out: it stops sending. */
  bool SignedOut();
  /**
   * This device is the account's only one: the newest card lists it alone (or, a new account's first device, none was
   * issued yet). False while another device is listed, this one is signed out, or no card of ours is at hand: a
   * profile reset takes the account's registration off our relays only on its last device.
   */
  bool OnlyDevice();
  /** The master takes another device off the list (revoke); an error on any other device. */
  Roe<AccountCard> RemoveDevice(const std::string& peer_id, int64_t now_ms);
  /** The master hands its role to another listed device (moves it first). */
  Roe<AccountCard> MakeMaster(const std::string& peer_id, int64_t now_ms);
  /**
   * The master gave out a transfer code: until `until_ms` a device that an older card of ours lists and the newest
   * does not is taken as joining (appended), not as signed out — the new device's card may reach the master after
   * the master issued another (a rename). In memory: a restart, or a restored master, expects none.
   */
  void ExpectJoin(int64_t until_ms);
  /** The same for `window_ms` from now, on the monotonic clock (no wall deadline to convert). */
  void ExpectJoinFor(int64_t window_ms);
  /**
   * Tests only: the clock of the recovery backoff and the join window (in-memory waits). The `now_ms` the methods take
   * is the wall clock (a card's issued_at, its verification); these waits are measured on this one, which never jumps
   * when the wall clock is set and counts time asleep (util::MonotonicNowMs by default).
   */
  void SetMonotonicClockForTest(std::function<int64_t()> clock);
  /** This device's entry on the card. */
  Roe<AccountCardDevice> Self();
  /** This device's PeerId (its mesh identity, from the device key). */
  Roe<std::string> DevicePeerId();
  /**
   * The relays this device registers on, preferred first, each with the relay id its address names (the caller leaves
   * out a relay whose address is not proved yet): the master's card lists the ones within the card's bounds (an
   * `http://` lab relay is left out), and its next Card() re-issues when they changed. True when the card's relays
   * changed.
   */
  bool SetRelays(const std::vector<AccountCardRelay>& relays);
  /** The account's relay entries on its card (pp-specs contracts/relay/CARD_ENTRIES.md). */
  struct RelayEntries {
    /** Its relays reached over Amp, preferred first; one also among SetRelays' is left out. */
    std::vector<AmpRelay> amp_relays;
    /** How contacts deliver to it. */
    DeliveryMode delivery = DeliveryMode::First;
    /** The relays it owns, its half of ownership. */
    std::vector<RelayId> owned_relays;

    bool operator==(const RelayEntries&) const = default;
  };
  /**
   * The relay entries the master's card carries: its next Card() re-issues when they changed. Until they are set
   * here its cards keep the newest card's, as a device that is not the master always does. Refused: a list outside
   * CARD_ENTRIES' bounds. True when they changed.
   */
  Roe<bool> SetRelayEntries(RelayEntries entries);
  /**
   * What device `peer_id` of the account can do (pp-specs CARD_ENTRIES.md § device_features; core/people/
   * DeviceFeatures.h): this device's own bits at startup, and another device's as it told this one. A card this device
   * issues carries every listed device's: as told here, else as the newest card says, else 0; no entry while none was
   * ever set. Any listed device's next Card() re-issues when the entry changed, and SetOnChanged's callback announces
   * it. True when this changed what was told.
   */
  bool SetDeviceFeatures(const std::string& peer_id, uint32_t features);
  /**
   * Runs when the account's card changed here — this device issued one, or took a sibling's newer one — so its
   * siblings hear of it and its own devices are reached; outside any lock.
   */
  void SetOnChanged(std::function<void(const AccountCard&)> on_changed) { on_changed_ = std::move(on_changed); }
  /**
   * Runs on the master when a card it takes in lists a device it did not (one just linked): the account's contacts are
   * worth telling — the master has them; the new device may not yet. Outside any lock.
   */
  void SetOnDeviceJoined(std::function<void(const AccountCard&)> on_joined) { on_joined_ = std::move(on_joined); }
  /**
   * How our card is asked of our relays' directories (the feature's wiring: our relays, preferred first, then the
   * org's; `done` once, any thread, never under this object's lock). None set: a device without its card waits.
   */
  using OwnCardLookup = std::function<void(const std::string& account_id, std::function<void(OwnCardAnswers)> done)>;
  void SetOwnCardLookup(OwnCardLookup lookup);
  /** Runs when where getting our card back stands changed (OwnDeviceList::recovery); outside any lock. */
  void SetOnRecoveryChanged(std::function<void()> changed);

  /** The first wait before asking our relays again when none answered; doubles to kRecoveryMaxRetryMs. */
  static constexpr int64_t kRecoveryFirstRetryMs = 5 * 1000;
  static constexpr int64_t kRecoveryMaxRetryMs = 5 * 60 * 1000;

private:
  /** What a card says besides its keys: what IssueLocked compares and signs. */
  struct CardContent {
    std::vector<AccountCardDevice> devices;
    std::string nickname;
    std::vector<AccountCardRelay> relays;
    int64_t initiation_floor = 0;
    pp::ExtArea ext;
    /**
     * The account the caller read the identity of ("": the identity's now). Nothing is issued when the identity holds
     * another account by the time the card is signed (a link or restore swapped it meanwhile).
     */
    std::string account_id;
  };
  /**
   * The card saying `content`: `base` when it says it all (and verifies), else a new one (`issued` set). Refused when
   * `base` or `content.account_id` is another account than the identity's keys now.
   */
  Roe<AccountCard> IssueLocked(const std::optional<AccountCard>& base, CardContent content, int64_t now_ms,
                               bool& issued);
  /** `base` was signed by the account for what it says; checked once per signature. */
  bool VerifiedLocked(const AccountCard& base, int64_t now_ms);
  /** The relays a card issued by this device lists: its own when it is the master, else the newest card's. */
  std::vector<AccountCardRelay> RelaysLocked(const std::vector<AccountCardDevice>& devices, const std::string& self,
                                             const std::optional<AccountCard>& newest) const;
  /**
   * The extension area a card issued by this device carries: the newest card's (its entries this build does not know
   * kept), with the master's relay entries when it set them; an Amp relay also among `relays` is left out.
   */
  pp::ExtArea ExtLocked(const std::vector<AccountCardDevice>& devices, const std::string& self,
                        const std::optional<AccountCard>& newest, const std::vector<AccountCardRelay>& relays) const;
  /** The master's relay entries (relay_entries_) into `ext`; an Amp relay also among `relays` left out. */
  void RelayEntriesLocked(pp::ExtArea& ext, const std::vector<AccountCardRelay>& relays) const;
  /** The `device_features` entry for `devices` into `ext` (SetDeviceFeatures). */
  void DeviceFeaturesLocked(pp::ExtArea& ext, const std::vector<AccountCardDevice>& devices,
                            const std::optional<AccountCard>& newest) const;
  Roe<AccountCard> ChangeList(const std::string& peer_id, bool make_master, int64_t now_ms);
  /** Our newest card: the newer of the identity's copy and the chat store's, the older brought up to it. */
  Roe<std::optional<AccountCard>> NewestLocked(int64_t now_ms);
  /** No card kept, no intent: whether to ask our relays now (none in flight, the backoff over; not after NotFound). */
  bool RecoveryDueLocked() const;
  int64_t MonoNowLocked() const;
  /** Asks our relays for our card (outside the lock). */
  void StartRecovery(const std::string& account_id);
  /** Their answers: the newest that checks out against our account key is kept, else NotFound or a backoff. */
  void OnRecoveryAnswers(const OwnCardAnswers& answers, int64_t now_ms);
  /** The newest of `answers`' cards that is ours: our Account ID and account keys, and its signature verifies. */
  std::optional<AccountCard> OursAmong(const OwnCardAnswers& answers, int64_t now_ms);
  void NotifyRecoveryChanged();

  IdentityStore& identity_;
  IAccountCardKeeper& cards_;
  std::mutex mutex_; // issuing a card
  std::mutex keys_mutex_;
  std::optional<KeyCard> keys_;
  std::pair<std::string, std::string> keys_of_; // under keys_mutex_: the identity's raw keys keys_ was made of
  std::function<void(const AccountCard&)> on_changed_;
  std::function<void(const AccountCard&)> on_joined_;
  int64_t join_expected_until_ms_ = 0;              // under mutex_; MonoNowLocked's clock
  std::function<int64_t()> mono_clock_;             // under mutex_; a test's, else util::MonotonicNowMs
  std::vector<AccountCardRelay> relays_;            // under mutex_
  std::optional<RelayEntries> relay_entries_;       // under mutex_
  std::map<std::string, uint32_t> device_features_; // under mutex_: by PeerId, as told (SetDeviceFeatures)
  std::string verified_signature_;                  // under mutex_: the kept card last found signed
  OwnCardLookup lookup_;                            // under mutex_
  std::function<void()> on_recovery_changed_;
  OwnCardRecovery recovery_ = OwnCardRecovery::None; // under mutex_: while no card is kept, or a stepped one
  bool recovery_in_flight_ = false;                  // under mutex_
  int64_t recovery_retry_at_ms_ = 0;                 // under mutex_; MonoNowLocked's clock
  int64_t recovery_backoff_ms_ = 0;                  // under mutex_
  /** What a lookup's answer reaches: this object while it lives (an answer may come after a teardown). */
  struct Life {
    std::mutex mutex;
    OwnCards* owner = nullptr;
  };
  std::shared_ptr<Life> life_;
};

} // namespace pp::core
