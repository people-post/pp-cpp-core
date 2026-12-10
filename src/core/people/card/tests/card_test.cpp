// The card (pp-specs contracts/sharing/CARD.md): its two forms, each entry's own check, the fingerprint and the
// earlier formats read as cards. Links pp_core_people_card alone.

#include "core/people/card/Card.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/TypedBlob.h"
#include "core/error/AppError.h"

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

const Key& Holder() {
  static const Key key = Key::Of(0x41);
  return key;
}
const Key& Transport() {
  static const Key key = Key::Of(0x42);
  return key;
}

CardLedgerKey SignedLedgerKey(const std::string& name, const std::string& role = "owner") {
  return SignCardLedgerKey(name, CardLedgerKey{.role = role, .public_key = Holder().typed, .issued_at = kNowMs},
                           Holder().Signer())
      .value();
}

CardRelayHost SignedRelayHost(const std::string& name) {
  return SignCardRelayHost(name,
                           CardRelayHost{.peer_id = Transport().PeerId(),
                                         .transport_key = Transport().typed,
                                         .signing_key = Holder().typed,
                                         .bindings = {"amp"},
                                         .issued_at = kNowMs},
                           Holder().Signer())
      .value();
}

CardMessaging Messaging() {
  return CardMessaging{.account_id = Holder().AccountId(), .reach = {CardReach{.device = Transport().PeerId()}}};
}

/** A device's PeerId: the PeerId of a key of `n` repeated (only its form matters to a hint). */
std::string DevicePeerId(const uint8_t n) {
  return pp::crypto::PeerIdFromMlDsaPublicKey(ByteVector(kMlDsa65PublicKeyBytes, n)).value();
}

/** The file's JSON, with `edit` applied to its first entry. */
std::string EditFirstEntry(const std::string& file, const std::function<void(Object&)>& edit) {
  Object json = ParseObject(file).value();
  Array entries = *json.getArray("entries");
  Object first = *asObject(entries.elements[0]);
  edit(first);
  entries.elements[0] = ObjectValue(first);
  json.set("entries", ArrayValue(entries.elements));
  return DumpJson(json);
}

TEST(CardTest, AFileOfEveryEntryReadsBackAsWritten) {
  const Card card{.name = "Alice Chen",
                  .entries = {Messaging(), SignedLedgerKey("Alice Chen"), SignedRelayHost("Alice Chen"),
                              CardLedgerAccount{.network_id = "pp-testnet-1", .account = 1048576}}};
  auto file = CardFileJson(card);
  ASSERT_TRUE(file) << file.error().message;
  auto read = ReadCardFile(*file, kNowMs);
  ASSERT_TRUE(read) << read.error().message;
  EXPECT_TRUE(read->dropped.empty());
  EXPECT_EQ(read->card, card);
}

TEST(CardTest, AnUnknownEntryTypeIsSkippedAndWrittenBackUnchanged) {
  const Card card{.name = "Bob", .entries = {Messaging()}};
  Object json = ParseObject(CardFileJson(card).value()).value();
  Array entries = *json.getArray("entries");
  Object future;
  future.set("type", "future-thing");
  future.set("x", int64_t{7});
  entries.elements.push_back(ObjectValue(future));
  json.set("entries", ArrayValue(entries.elements));
  auto read = ReadCardFile(DumpJson(json), kNowMs);
  ASSERT_TRUE(read);
  ASSERT_EQ(read->card.entries.size(), 2u);
  const auto* other = std::get_if<CardOtherEntry>(&read->card.entries[1]);
  ASSERT_NE(other, nullptr);
  EXPECT_EQ(other->json, future);
  auto again = ReadCardFile(CardFileJson(read->card).value(), kNowMs);
  ASSERT_TRUE(again);
  EXPECT_EQ(again->card, read->card);
}

TEST(CardTest, AnUnknownRoleIsSkippedNotDropped) {
  const std::string file =
      EditFirstEntry(CardFileJson(Card{.name = "Carol", .entries = {SignedLedgerKey("Carol")}}).value(),
                     [](Object& entry) { entry.set("role", "astronaut"); });
  auto read = ReadCardFile(file, kNowMs);
  ASSERT_TRUE(read);
  EXPECT_TRUE(std::holds_alternative<CardOtherEntry>(read->card.entries[0]));
}

TEST(CardTest, ALedgerKeyThatDoesNotCheckOutIsDroppedWithWhy) {
  const std::string signed_file =
      CardFileJson(Card{.name = "Dave", .entries = {SignedLedgerKey("Dave"), Messaging()}}).value();
  const std::string renamed = [&] {
    Object json = ParseObject(signed_file).value();
    json.set("name", "Mallory");
    return DumpJson(json);
  }();
  for (const std::string& file :
       {renamed, EditFirstEntry(signed_file, [](Object& e) { e.set("fingerprint", "0000-0000-0000-0000"); }),
        EditFirstEntry(signed_file, [](Object& e) { e.set("issued_at", kNowMs + kCardClockSkewMs + 1); }),
        EditFirstEntry(signed_file, [](Object& e) { e.set("role", "admin"); })}) {
    auto read = ReadCardFile(file, kNowMs);
    ASSERT_TRUE(read) << read.error().message;
    ASSERT_EQ(read->dropped.size(), 1u);
    EXPECT_EQ(read->dropped[0].index, 0u);
    EXPECT_EQ(read->dropped[0].type, kCardEntryLedgerKey);
    EXPECT_FALSE(read->dropped[0].why.empty());
    ASSERT_EQ(read->card.entries.size(), 1u); // the messaging entry stays
  }
}

TEST(CardTest, ARelayHostMustBeItsTransportKeysAndSignedByItsSigningKey) {
  const std::string file = CardFileJson(Card{.name = "relay-1", .entries = {SignedRelayHost("relay-1")}}).value();
  EXPECT_TRUE(ReadCardFile(file, kNowMs));
  const std::string other_peer = Key::Of(0x43).PeerId();
  const std::string swapped = Base64Encode(Key::Of(0x43).typed);
  EXPECT_FALSE(ReadCardFile(EditFirstEntry(file, [&](Object& e) { e.set("peer_id", other_peer); }), kNowMs));
  EXPECT_FALSE(ReadCardFile(EditFirstEntry(file,
                                           [&](Object& e) {
                                             e.set("transport_public_key_b64", swapped);
                                             e.set("peer_id", Key::Of(0x43).PeerId());
                                           }),
                            kNowMs));
  EXPECT_FALSE(ReadCardFile(
      EditFirstEntry(file, [](Object& e) { e.set("bindings", ArrayValue({Value(std::string("smtp"))})); }), kNowMs));
}

TEST(CardTest, AVersionAboveOneIsUpdateNeededAndAnotherFormatIsRefusedByName) {
  Object json = ParseObject(CardFileJson(Card{.name = "Eve", .entries = {Messaging()}}).value()).value();
  json.set("version", int64_t{2});
  auto newer = ReadCardFile(DumpJson(json), kNowMs);
  ASSERT_FALSE(newer);
  EXPECT_TRUE(AppError::IsNewerFormat(newer.error()));
  json.set("format", "pp-ledger-operation");
  auto other = ReadCardFile(DumpJson(json), kNowMs);
  ASSERT_FALSE(other);
  EXPECT_NE(other.error().message.find("pp-ledger-operation"), std::string::npos);
}

TEST(CardTest, ACardThatHoldsASecretIsRefused) {
  const std::string file = EditFirstEntry(CardFileJson(Card{.name = "Frank", .entries = {Messaging()}}).value(),
                                          [](Object& e) { e.set("seed_b64", "AAAA"); });
  EXPECT_FALSE(ReadCardFile(file, kNowMs));
}

TEST(CardTest, TheTextFormCarriesPointersAndIsFoundInsideWords) {
  const Card card{.name = "Grace",
                  .entries = {Messaging(), SignedLedgerKey("Grace"),
                              CardLedgerAccount{.network_id = "pp-testnet-1", .account = 7}}};
  auto text = CardText(card);
  ASSERT_TRUE(text) << text.error().message;
  EXPECT_EQ(text->rfind(kCardTextPrefix, 0), 0u);
  auto read = FindCardText("Add me: " + *text + ". Thanks!");
  ASSERT_TRUE(read) << read.error().message;
  const Card expected{.name = "Grace", .entries = {Messaging(), card.entries[2]}};
  EXPECT_EQ(read->card, expected);
}

TEST(CardTest, TheTextFormDropsAnEntryItDoesNotCarry) {
  Object entry;
  entry.set("type", kCardEntryLedgerKey);
  Object json;
  json.set("name", "Heidi");
  json.set(
      "entries",
      ArrayValue(
          {ObjectValue(entry),
           ObjectValue(Object(ParseObject(R"({"type":"ledger-account","network_id":"n","account":"1"})").value()))}));
  const std::string body = DumpJson(json);
  auto read = FindCardText(kCardTextPrefix + Base64UrlEncode(ByteVector(body.begin(), body.end())));
  ASSERT_TRUE(read);
  ASSERT_EQ(read->dropped.size(), 1u);
  EXPECT_EQ(read->card.entries.size(), 1u);
}

TEST(CardTest, TheTextFormIsBoundedAt1536Bytes) {
  const auto text_of = [](const size_t size) {
    Object json;
    json.set("name", "Ivan");
    json.set(
        "entries",
        ArrayValue({ObjectValue(ParseObject(R"({"type":"ledger-account","network_id":"n","account":"1"})").value())}));
    json.set("pad", "");
    const size_t base = DumpJson(json).size();
    json.set("pad", std::string(size - base, 'x'));
    const std::string body = DumpJson(json);
    EXPECT_EQ(body.size(), size);
    return kCardTextPrefix + Base64UrlEncode(ByteVector(body.begin(), body.end()));
  };
  EXPECT_TRUE(FindCardText(text_of(kMaxCardTextJsonBytes)));
  EXPECT_FALSE(FindCardText(text_of(kMaxCardTextJsonBytes + 1)));
}

TEST(CardTest, HintsOutOfBoundsAreDroppedAndTheEntryHolds) {
  CardMessaging messaging = Messaging();
  messaging.reach.clear();
  messaging.reach.push_back(CardReach{.device = "QmNotAPeerId"});
  for (uint8_t i = 0; i < 7; ++i) {
    messaging.reach.push_back(CardReach{.device = DevicePeerId(i)});
  }
  messaging.reach.push_back(CardReach{.relay = RelayAddress{.origin = "http://lab.local", .relay_id = {}}});
  Object json = ParseObject(CardFileJson(Card{.name = "Judy", .entries = {messaging}}).value()).value();
  auto read = ReadCardFile(DumpJson(json), kNowMs);
  ASSERT_TRUE(read);
  const auto& reach = std::get<CardMessaging>(read->card.entries[0]).reach;
  ASSERT_EQ(reach.size(), kMaxCardDeviceHints);
  EXPECT_EQ(reach[0].device, DevicePeerId(0)); // the hint that is not a PeerId is dropped
}

TEST(CardTest, ARenamedCardIsRefusedUntilItsKeysSignAgain) {
  const Card renamed{.name = "Bob", .entries = {SignedLedgerKey("Ann")}};
  auto refused = CardFileJson(renamed);
  ASSERT_FALSE(refused);
  EXPECT_NE(refused.error().message.find("sign it again"), std::string::npos);
  EXPECT_FALSE(CardFileJson(Card{.name = "Bob", .entries = {SignedRelayHost("Ann")}}));
  EXPECT_TRUE(CardFileJson(Card{.name = "Bob", .entries = {SignedLedgerKey("Bob"), SignedRelayHost("Bob")}}));
}

TEST(CardTest, AMessagingEntryWithAnAccountCardIsSkippedByAReaderThatCannotCheckIt) {
  CardMessaging messaging = Messaging();
  messaging.account_card = ParseObject(R"({"card_version":5})").value();
  const std::string file = CardFileJson(Card{.name = "Ann", .entries = {messaging}}).value();

  // This target alone (the ledger's client, a node): kept as read, never shown as checked.
  auto alone = ReadCardFile(file, kNowMs);
  ASSERT_TRUE(alone) << alone.error().message;
  ASSERT_TRUE(std::holds_alternative<CardOtherEntry>(alone->card.entries.at(0)));
  EXPECT_EQ(CardEntryType(alone->card.entries[0]), kCardEntryMessaging);
  EXPECT_EQ(CardFileJson(alone->card).value(), file);

  // With a check: what it refuses is dropped with why, what it passes is read.
  auto refused = ReadCardFile(file, kNowMs, [](const CardMessaging&, int64_t) -> Roe<void> { return Error("no"); });
  EXPECT_FALSE(refused); // its one entry dropped: nothing left
  auto passed = ReadCardFile(file, kNowMs, [](const CardMessaging&, int64_t) -> Roe<void> { return {}; });
  ASSERT_TRUE(passed) << passed.error().message;
  EXPECT_TRUE(std::get<CardMessaging>(passed->card.entries.at(0)).account_card);
}

TEST(CardTest, TheTextFormIsRefusedPastItsBoundBeforeDecoding) {
  auto over = FindCardText(std::string(kCardTextPrefix) + std::string(2049, 'A'));
  ASSERT_FALSE(over);
  EXPECT_NE(over.error().message.find("over 1536"), std::string::npos);
  auto at_bound = FindCardText(std::string(kCardTextPrefix) + std::string(2048, 'A')); // 1536 bytes, not JSON
  ASSERT_FALSE(at_bound);
  EXPECT_EQ(at_bound.error().message.find("over 1536"), std::string::npos);
}

TEST(CardTest, ACardWithNoEntryLeftSaysWhyEachWasDropped) {
  const std::string file = CardFileJson(Card{.name = "Ann", .entries = {SignedLedgerKey("Ann")}}).value();
  Object renamed = ParseObject(file).value();
  renamed.set("name", "Bob");
  auto read = ReadCardFile(DumpJson(renamed), kNowMs);
  ASSERT_FALSE(read);
  EXPECT_EQ(read.error().message,
            "no entry of the card checks out: entry 1 (ledger-key): the signature does not verify");
  EXPECT_EQ(DescribeCardDropped({{.index = 0, .type = "ledger-key", .why = "a"}, {.index = 2, .type = "", .why = "b"}}),
            "entry 1 (ledger-key): a; entry 3: b");
}

TEST(CardTest, TheFingerprintIsTheAccountIdsFirstBytes) {
  const Key& key = Holder();
  const std::string fingerprint = KeyFingerprint(key.pair.public_key);
  EXPECT_EQ(fingerprint.size(), 19u);
  EXPECT_EQ(fingerprint[4], '-');
  EXPECT_EQ(AccountIdFingerprint(key.AccountId()).value(), fingerprint);
  EXPECT_EQ(TypedKeyFingerprint(key.typed).value(), fingerprint);
}

TEST(CardTest, ANameIsOneTo64CharactersWithNoControlCharacter) {
  EXPECT_TRUE(IsCardName("Zoë 陈"));
  EXPECT_TRUE(IsCardName(std::string(64, 'a')));
  EXPECT_FALSE(IsCardName(""));
  EXPECT_FALSE(IsCardName(std::string(65, 'a')));
  EXPECT_FALSE(IsCardName("tab\there"));
  EXPECT_FALSE(IsCardName("\xC3"));
}

TEST(CardTest, AContactLocatorReadsAsACardWithOneMessagingEntry) {
  const std::string body = R"({"account_id":")" + Holder().AccountId() + R"(","nickname":"alice","devices":[")" +
                           DevicePeerId(1) + R"(","QmB",")" + DevicePeerId(2) + R"("]})";
  auto read = FindCardText("pp-browser-contact-v1:" + Base64UrlEncode(ByteVector(body.begin(), body.end())));
  ASSERT_TRUE(read) << read.error().message;
  EXPECT_EQ(read->card.name, "alice");
  const auto& messaging = std::get<CardMessaging>(read->card.entries.at(0));
  EXPECT_EQ(messaging.account_id, Holder().AccountId());
  ASSERT_EQ(messaging.reach.size(), 2u); // "QmB" is not a PeerId
  EXPECT_EQ(messaging.reach[1].device, DevicePeerId(2));
}

TEST(CardTest, TheEarlierFilesReadAsKeysTheirHoldersDidNotSign) {
  Object request;
  request.set("kind", "pp-relay-operator-request");
  request.set("version", int64_t{1});
  request.set("peer_id", Transport().PeerId());
  request.set("transport_public_key_b64", Base64Encode(Transport().typed));
  request.set("signing_public_key_b64", Base64Encode(Holder().typed));
  request.set("bindings", ArrayValue({Value(std::string("amp"))}));
  auto host = ReadCardFile(DumpJson(request), kNowMs);
  ASSERT_TRUE(host) << host.error().message;
  EXPECT_FALSE(std::get<CardRelayHost>(host->card.entries.at(0)).SignedByHolder());
  EXPECT_FALSE(CardFileJson(Card{.name = "relay", .entries = host->card.entries}));

  Object key_card;
  key_card.set("format", "pp-ledger-apps-keycard");
  key_card.set("version", int64_t{1});
  key_card.set("name", "Kim");
  key_card.set("role", "admin");
  key_card.set("publicKey", BytesToHex(Holder().pair.public_key));
  auto key = ReadCardFile(DumpJson(key_card), kNowMs);
  ASSERT_TRUE(key) << key.error().message;
  const auto& entry = std::get<CardLedgerKey>(key->card.entries.at(0));
  EXPECT_FALSE(entry.SignedByHolder());
  EXPECT_EQ(entry.public_key, Holder().typed);
}

} // namespace
} // namespace pp::core
