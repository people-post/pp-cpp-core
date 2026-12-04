#pragma once

#include "core/crypto/CryptoTypes.h"
#include "core/crypto/RelayId.h"

#include "common/Error.h"
#include "common/Value.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <variant>
#include <vector>
#include "core/types/CommonNames.h"

/**
 * The card (pp-specs contracts/sharing/CARD.md; programs/cards SC001–SC004, SC009, SC010): who someone is, in one
 * format for every app — a name and typed entries, each checked on its own. Two forms: the text `pp-card-v1:` points
 * (a QR code, a link, paste), the file `.ppcard` carries (keys, signed account cards).
 *
 * This is the codec: the JSON, the text form, the signing bytes of `ledger-key` and `relay-host` and their checks, the
 * fingerprint, the earlier formats read as cards. It links pp-cpp-common, pp-cpp-crypto and pp-cpp-core's crypto
 * only, so pp-ledger's `pp-client` and pp-node link it alone. Checking a `messaging` entry's account card is the
 * account card's (core/people/CardMessaging.h); fetching one for an Account ID is the app's.
 */
namespace pp::core {

inline constexpr char kCardFormat[] = "pp-card";
inline constexpr int64_t kCardVersion = 1;
inline constexpr char kCardTextPrefix[] = "pp-card-v1:";
/** The text form's JSON is at most this many bytes (a QR code a phone reads easily). */
inline constexpr size_t kMaxCardTextJsonBytes = 1536;
/** A card file is at most this many bytes. */
inline constexpr size_t kMaxCardFileBytes = 128 * 1024;
inline constexpr size_t kMaxCardNameCodePoints = 64;
inline constexpr size_t kMaxCardEntries = 8;
/** How far ahead of the reader's clock an entry's `issued_at` may be. */
inline constexpr int64_t kCardClockSkewMs = 5 * 60 * 1000;

inline constexpr char kCardEntryMessaging[] = "messaging";
inline constexpr char kCardEntryLedgerKey[] = "ledger-key";
inline constexpr char kCardEntryRelayHost[] = "relay-host";
inline constexpr char kCardEntryLedgerAccount[] = "ledger-account";

inline constexpr char kCardLedgerKeyDomain[] = "pp-card:ledger-key";
inline constexpr char kCardRelayHostDomain[] = "pp-card:relay-host";
/** The version byte after either domain. */
inline constexpr uint8_t kCardSignedBytesVersion = 1;

/** `messaging` reach hints: at most this many in all, and of each kind. */
inline constexpr size_t kMaxCardReachHints = 8;
inline constexpr size_t kMaxCardRelayHints = 4;
inline constexpr size_t kMaxCardNodeRelayHints = 4;
inline constexpr size_t kMaxCardDeviceHints = 5;
inline constexpr size_t kMaxCardNodeRelayAddrs = 2;
inline constexpr size_t kMaxCardNodeRelayAddrBytes = 256;

/** A relay without an `https://` address, as the node relay link names it (pp-specs contracts/relay/LINK.md). */
struct CardNodeRelay {
  std::string peer_id;
  RelayId relay_id;
  std::vector<std::string> addrs;

  bool operator==(const CardNodeRelay&) const = default;
};

/** One `reach` hint: exactly one of the three is set. */
struct CardReach {
  std::optional<RelayAddress> relay;
  std::optional<CardNodeRelay> node_relay;
  /** A PeerId of one of the account's devices (IsMlDsaPeerIdForm: a hint of another form is dropped). */
  std::optional<std::string> device;

  bool operator==(const CardReach&) const = default;
};

/** Where to reach the account in the app (ACCOUNT_CARD). */
struct CardMessaging {
  std::string account_id;
  std::vector<CardReach> reach;
  /**
   * The account's card (v5) as the file carries it; never in the text form. An entry read with one has passed the
   * reader's account card check (ReadCardFile); one built to be written is checked by whoever reads it.
   */
  std::optional<Object> account_card;

  bool operator==(const CardMessaging&) const = default;
};

/** A public key its holder signs for a role on a ledger network. File form only. */
struct CardLedgerKey {
  std::string role;
  /** Typed (the algorithm id, then the key). */
  ByteVector public_key;
  int64_t issued_at = 0;
  /** Typed; empty for a key read from an earlier format, which its holder did not sign. */
  ByteVector signature;

  /** The holder signed the entry (an earlier format's key is usable only after its fingerprint is compared). */
  bool SignedByHolder() const { return !signature.empty(); }
  bool operator==(const CardLedgerKey&) const = default;
};

/** A relay host's keys, for its operators to certify (SC009). File form only. */
struct CardRelayHost {
  std::string peer_id;
  /** Typed: its PeerId is `peer_id`. */
  ByteVector transport_key;
  /** Typed: the relay's signing key, which signs the entry. */
  ByteVector signing_key;
  /** `amp`, `https`: 1 or 2, distinct, in the order written. */
  std::vector<std::string> bindings;
  int64_t issued_at = 0;
  /** Typed; empty for a request read from the earlier unsigned file. */
  ByteVector signature;

  bool SignedByHolder() const { return !signature.empty(); }
  bool operator==(const CardRelayHost&) const = default;
};

/** An account on a ledger network, to pay or to look up. */
struct CardLedgerAccount {
  std::string network_id;
  uint64_t account = 0;

  bool operator==(const CardLedgerAccount&) const = default;
};

/**
 * An entry this reader does not read: an unknown type, a `ledger-key` of a role it does not know, or a `messaging`
 * entry carrying an account card when the reader has no account card check (ReadCardFile). Kept as read, so a card
 * saved again writes it back unchanged.
 */
struct CardOtherEntry {
  Object json;
  /** Why it was skipped, for the reader to say. */
  std::string why;

  bool operator==(const CardOtherEntry&) const = default;
};

using CardEntry = std::variant<CardMessaging, CardLedgerKey, CardRelayHost, CardLedgerAccount, CardOtherEntry>;

/** The entry's `type`. */
std::string CardEntryType(const CardEntry& entry);

struct Card {
  /**
   * What the holder calls themselves: a hint, never an identity. Empty only in a card read from an earlier format
   * that had none (a request file; a locator without a nickname).
   */
  std::string name;
  std::vector<CardEntry> entries;

  bool operator==(const Card&) const = default;
};

/** An entry the reader left out: its place in the card as written, its type and why. */
struct CardDropped {
  size_t index = 0;
  std::string type;
  std::string why;

  bool operator==(const CardDropped&) const = default;
};

/** A card read: the entries that passed their checks or were skipped (CardOtherEntry), and those dropped. */
struct CardRead {
  Card card;
  std::vector<CardDropped> dropped;
};

/**
 * What a reader tells a person about the entries it dropped: "entry 1 (ledger-key): the signature does not verify;
 * entry 2 (…): …", numbered from 1 as written. A card with no entry left is refused with this as its why.
 */
std::string DescribeCardDropped(const std::vector<CardDropped>& dropped);

/** The roles a `ledger-key` entry names (CARD.md § Roles). */
bool IsKnownCardLedgerKeyRole(std::string_view role);
/** 1 to 64 Unicode code points of valid UTF-8, no control characters. */
bool IsCardName(std::string_view name);

/**
 * The fingerprint people compare (SC004): the first 8 bytes of BLAKE2b-256 of the raw public key, lowercase hex in
 * four groups, `1a2b-3c4d-5e6f-7a8b`. Display only.
 */
std::string KeyFingerprint(std::span<const uint8_t> raw_public_key);
/** The same of a typed key (the algorithm id, then the key); an error when it is not a known signing key. */
Roe<std::string> TypedKeyFingerprint(std::span<const uint8_t> typed_public_key);
/** An Account ID's: the first 8 bytes it encodes. An error when it is not an Account ID's form. */
Roe<std::string> AccountIdFingerprint(std::string_view account_id);
/** `account:` and the base64url (unpadded) of 32 bytes. */
bool IsAccountIdForm(std::string_view account_id);

/**
 *   "pp-card:ledger-key" 00 ‖ u8 1 ‖ LenUtf8 name ‖ LenUtf8 role ‖ LenBytes public key (typed) ‖ i64 issued_at
 */
ByteVector CardLedgerKeySignBytes(std::string_view name, const CardLedgerKey& key);
/**
 *   "pp-card:relay-host" 00 ‖ u8 1 ‖ LenUtf8 name ‖ LenUtf8 peer_id ‖ LenBytes transport key (typed)
 *     ‖ LenBytes signing key (typed) ‖ u64 b ‖ b × LenUtf8 binding ‖ i64 issued_at
 */
ByteVector CardRelayHostSignBytes(std::string_view name, const CardRelayHost& host);

/** Signs bytes with the entry's key: the raw signature (the codec types it). */
using CardSignFn = std::function<Roe<ByteVector>(const ByteVector& bytes)>;
/** `key` (all but its signature) signed under the card's `name`. */
Roe<CardLedgerKey> SignCardLedgerKey(std::string_view name, CardLedgerKey key, const CardSignFn& sign);
/** `host` (all but its signature) signed under the card's `name` by its signing key. */
Roe<CardRelayHost> SignCardRelayHost(std::string_view name, CardRelayHost host, const CardSignFn& sign);

/**
 * A `ledger-key` entry checks out under the card's `name`: the key reads, it signed the bytes, `issued_at` is above 0
 * and at most 5 minutes ahead of `now_ms`. (Its role is the reader's: an unknown one is skipped.)
 */
Roe<void> VerifyCardLedgerKey(std::string_view name, const CardLedgerKey& key, int64_t now_ms);
/**
 * A `relay-host` entry checks out: as a `ledger-key`, by its signing key, and `peer_id` is the transport key's PeerId,
 * the bindings are 1 or 2 of `amp`, `https`, distinct.
 */
Roe<void> VerifyCardRelayHost(std::string_view name, const CardRelayHost& host, int64_t now_ms);

/**
 * The file form's JSON: `format`, `version`, `name`, then each entry (a CardOtherEntry as it was read). Refused when
 * the name or the number of entries is out of bounds, an entry is unsigned (an earlier format's: it is never written
 * as a card), a signed entry's signature is not over this `name` (a card renamed after its keys signed: sign them
 * again, SignCardLedgerKey / SignCardRelayHost), or the file is over 128 KiB. Only the signature is checked here: the
 * reader checks the rest.
 */
Roe<std::string> CardFileJson(const Card& card);
/**
 * The text form, `pp-card-v1:` and the base64url of the JSON without `format` and `version`: only `messaging` (without
 * its account card) and `ledger-account` entries go in. Refused when none is left or the JSON is over 1536 bytes.
 */
Roe<std::string> CardText(const Card& card);

/**
 * Checks a `messaging` entry's account card at `now_ms`: an error drops the entry. VerifyCardMessaging
 * (core/people/CardMessaging.h) is the one, in pp_core_people, outside this narrow target.
 */
using CardAccountCardCheck = std::function<Roe<void>(const CardMessaging& messaging, int64_t now_ms)>;

/**
 * Reads a card file (`.ppcard`): a UTF-8 JSON object of at most 128 KiB. `format` other than `pp-card` is refused
 * naming it; `version` above 1 is AppError::NewerFormat. Each entry is checked on its own at `now_ms`; one that fails
 * is dropped, with why. Refused: no name, no entries or more than 8, none left, or a field of a secret format anywhere
 * (FILES.md § Never a secret).
 *
 * A `messaging` entry carrying an account card is checked by `check_account_card`. Without one (this target alone:
 * pp-client, pp-node) the entry is one this reader cannot check: skipped, a CardOtherEntry kept on saving (CARD.md §
 * The card). An app that shows contacts reads with ReadCardFileChecked (core/people/CardMessaging.h).
 *
 * The earlier files read as cards (CARD.md § Earlier formats): `pp-relay-operator-request` v1 as one unsigned
 * `relay-host` entry, `pp-ledger-apps-keycard` v1 as one unsigned `ledger-key` entry.
 */
Roe<CardRead> ReadCardFile(std::string_view text, int64_t now_ms, const CardAccountCardCheck& check_account_card = {});
/**
 * Reads the first card in `text`: `pp-card-v1:` and every base64url character after it, so words may wrap it. Only
 * `messaging` (an account card in it is ignored) and `ledger-account` entries are read; others are dropped. Refused:
 * it is over 1536 bytes (its base64url over 2048 characters, refused before decoding), does not decode, or is not a
 * JSON object. With no `pp-card-v1:`, the first
 * `pp-browser-contact-v1:` is read as a card with one `messaging` entry.
 */
Roe<CardRead> FindCardText(std::string_view text);

} // namespace pp::core
