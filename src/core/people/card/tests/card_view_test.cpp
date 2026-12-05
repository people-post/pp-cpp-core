// What a screen shows of a card read (core/people/card/CardView.h): every entry as written, with how far it checked
// out.
#include "core/people/card/CardView.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/TypedBlob.h"

#include "common/ValueJson.h"
#include "crypto/PeerId.h"

#include <gtest/gtest.h>

#include <string>

namespace pp::core {
namespace {

constexpr int64_t kNowMs = 1796342400000;

struct Key {
  MlDsaKeyPair pair;
  ByteVector typed;

  static Key Of(const uint8_t seed) {
    Key key;
    key.pair = MlDsa::GenerateKeyPairFromSeed(ByteVector(pp::crypto::kMlDsa65SeedBytes, seed)).value();
    key.typed = TypedSigningPublicKey(key.pair.public_key).value();
    return key;
  }
  CardSignFn Signer() const {
    return [secret = pair.secret_key](const ByteVector& bytes) { return MlDsa::Sign(secret, bytes); };
  }
  std::string PeerId() const { return pp::crypto::PeerIdFromMlDsaPublicKey(pair.public_key).value(); }
  std::string AccountId() const { return AccountIdFromMlDsaPublicKey(pair.public_key).value(); }
};

const Key& Alice() {
  static const Key key = Key::Of(0x51);
  return key;
}
const Key& Relay() {
  static const Key key = Key::Of(0x52);
  return key;
}

CardMessaging AliceMessaging() {
  CardMessaging messaging{.account_id = Alice().AccountId()};
  messaging.reach.push_back(
      {.relay = RelayAddress{.origin = "https://relay.example.org",
                             .relay_id = RelayId::FromRaw(ByteVector(kRelayIdBytes, 0x42)).value()}});
  messaging.reach.push_back({.device = Alice().PeerId()});
  messaging.reach.push_back({.device = Relay().PeerId()});
  return messaging;
}

CardLedgerKey AliceKey(const std::string& name) {
  return SignCardLedgerKey(name, CardLedgerKey{.role = "owner", .public_key = Alice().typed, .issued_at = kNowMs},
                           Alice().Signer())
      .value();
}

CardRelayHost RelayHost(const std::string& name) {
  return SignCardRelayHost(name,
                           CardRelayHost{.peer_id = Relay().PeerId(),
                                         .transport_key = Relay().typed,
                                         .signing_key = Alice().typed,
                                         .bindings = {"amp"},
                                         .issued_at = kNowMs},
                           Alice().Signer())
      .value();
}

/** The file of `card` with `extra` (an entry's JSON) inserted at `at`. */
std::string WithEntryAt(const Card& card, const size_t at, const std::string& extra) {
  Object json = ParseObject(CardFileJson(card).value()).value();
  Array entries = *json.getArray("entries");
  entries.elements.insert(entries.elements.begin() + static_cast<std::ptrdiff_t>(at),
                          ObjectValue(ParseObject(extra).value()));
  json.set("entries", ArrayValue(std::move(entries.elements)));
  return DumpJson(json);
}

} // namespace

TEST(CardViewTest, EveryEntryShowsHowFarItCheckedOut) {
  const Card card{.name = "Alice Chen",
                  .entries = {AliceMessaging(), AliceKey("Alice Chen"), RelayHost("Alice Chen"),
                              CardLedgerAccount{.network_id = "pp-testnet-1", .account = 7}}};
  auto read = ReadCardFile(WithEntryAt(card, 4, R"({"type":"future-entry","x":1})"), kNowMs);
  ASSERT_TRUE(read) << read.error().message;
  const CardView view = ViewOfCard(*read);

  EXPECT_EQ(view.name, "Alice Chen");
  EXPECT_FALSE(view.verified_name) << "no account card checked";
  const std::string alice = KeyFingerprint(Alice().pair.public_key);
  EXPECT_EQ(view.fingerprint, alice) << "the first entry's: the Account ID's";
  ASSERT_EQ(view.entries.size(), 5u);

  const CardEntryView& messaging = view.entries[0];
  EXPECT_EQ(messaging.type, kCardEntryMessaging);
  EXPECT_EQ(messaging.status, CardEntryStatus::Hint) << "no account card: the app fetches one";
  EXPECT_EQ(messaging.account_id, Alice().AccountId());
  EXPECT_EQ(messaging.fingerprint, alice);
  EXPECT_EQ(messaging.relays, 1u);
  EXPECT_EQ(messaging.devices, 2u);

  EXPECT_EQ(view.entries[1].status, CardEntryStatus::Verified);
  EXPECT_EQ(view.entries[1].role, "owner");
  EXPECT_EQ(view.entries[1].fingerprint, alice);

  EXPECT_EQ(view.entries[2].status, CardEntryStatus::Verified);
  EXPECT_EQ(view.entries[2].peer_id, Relay().PeerId());
  EXPECT_EQ(view.entries[2].bindings, std::vector<std::string>{"amp"});
  EXPECT_EQ(view.entries[2].fingerprint, alice) << "the relay's signing key's";

  EXPECT_EQ(view.entries[3].status, CardEntryStatus::Hint) << "looked up on its network before use";
  EXPECT_EQ(view.entries[3].network_id, "pp-testnet-1");
  EXPECT_EQ(view.entries[3].account, 7u);

  EXPECT_EQ(view.entries[4].type, "future-entry");
  EXPECT_EQ(view.entries[4].status, CardEntryStatus::Skipped);
  EXPECT_FALSE(view.entries[4].why.empty());
  for (size_t i = 0; i < view.entries.size(); ++i) {
    EXPECT_EQ(view.entries[i].index, i);
  }
}

TEST(CardViewTest, ADroppedEntryKeepsItsPlaceAndWhy) {
  // A key signed under another name ("Mallory"), put between two entries that hold: it is dropped.
  const Object mallory =
      ParseObject(CardFileJson(Card{.name = "Mallory", .entries = {AliceKey("Mallory")}}).value()).value();
  const Card card{.name = "Alice Chen",
                  .entries = {CardLedgerAccount{.network_id = "pp-testnet-1", .account = 8},
                              CardLedgerAccount{.network_id = "pp-testnet-1", .account = 7}}};
  Object json = ParseObject(CardFileJson(card).value()).value();
  Array entries = *json.getArray("entries");
  entries.elements.insert(entries.elements.begin() + 1, mallory.getArray("entries")->elements.at(0));
  json.set("entries", ArrayValue(std::move(entries.elements)));

  auto read = ReadCardFile(DumpJson(json), kNowMs);
  ASSERT_TRUE(read) << read.error().message;
  const CardView view = ViewOfCard(*read);
  ASSERT_EQ(view.entries.size(), 3u);
  EXPECT_EQ(view.entries[0].account, 8u);
  EXPECT_EQ(view.entries[1].index, 1u);
  EXPECT_EQ(view.entries[1].type, kCardEntryLedgerKey);
  EXPECT_EQ(view.entries[1].status, CardEntryStatus::Dropped);
  EXPECT_NE(view.entries[1].why.find("signature"), std::string::npos) << view.entries[1].why;
  EXPECT_EQ(view.entries[2].index, 2u);
  EXPECT_EQ(view.entries[2].account, 7u);
}

TEST(CardViewTest, AVerifiedAccountCardGivesTheNameToShow) {
  CardMessaging messaging = AliceMessaging();
  messaging.account_card = ParseObject(R"({"card_version":5,"nickname":"alice"})").value();
  const std::string file = CardFileJson(Card{.name = "Alice Chen", .entries = {messaging}}).value();

  // Read with a check that passes: the entry is Verified, its nickname the name to show.
  auto checked = ReadCardFile(file, kNowMs, [](const CardMessaging&, int64_t) -> Roe<void> { return {}; });
  ASSERT_TRUE(checked) << checked.error().message;
  const CardView view = ViewOfCard(*checked);
  EXPECT_EQ(view.name, "Alice Chen") << "the card's word";
  ASSERT_TRUE(view.verified_name);
  EXPECT_EQ(*view.verified_name, "alice") << "the verified card's";
  EXPECT_EQ(view.entries.at(0).status, CardEntryStatus::Verified);

  // Read by a reader with no check: skipped, never shown as verified, its fingerprint still there.
  auto alone = ReadCardFile(file, kNowMs);
  ASSERT_TRUE(alone) << alone.error().message;
  const CardView skipped = ViewOfCard(*alone);
  EXPECT_FALSE(skipped.verified_name);
  EXPECT_EQ(skipped.entries.at(0).status, CardEntryStatus::Skipped);
  EXPECT_EQ(skipped.fingerprint, KeyFingerprint(Alice().pair.public_key));
}

TEST(CardViewTest, AnEarlierKeyCardIsUnsigned) {
  Object key_card;
  key_card.set("format", "pp-ledger-apps-keycard");
  key_card.set("version", int64_t{1});
  key_card.set("name", "Kim");
  key_card.set("role", "admin");
  key_card.set("publicKey", BytesToHex(Alice().pair.public_key));
  auto read = ReadCardFile(DumpJson(key_card), kNowMs);
  ASSERT_TRUE(read) << read.error().message;
  const CardView view = ViewOfCard(*read);
  ASSERT_EQ(view.entries.size(), 1u);
  EXPECT_EQ(view.entries[0].status, CardEntryStatus::Unsigned);
  EXPECT_EQ(view.entries[0].role, "admin");
  EXPECT_EQ(view.fingerprint, KeyFingerprint(Alice().pair.public_key));
}

} // namespace pp::core
