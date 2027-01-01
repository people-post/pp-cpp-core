// Account card v5 and the key card: their bytes, their bounds and the receiver's order. The frozen vectors are
// account_card_vectors_test.cpp's.

#include "core/people/AccountCard.h"
#include "core/people/CardKeys.h"
#include "core/people/PeerCards.h"
#include "core/people/testing/InMemoryPeerCards.h"

#include "core/people/tests/TestAccount.h"

#include "common/ValueJson.h"
#include "core/crypto/Sha256Hex.h"
#include "core/crypto/SignedBytes.h"
#include "core/error/AppError.h"

#include <gtest/gtest.h>

#include <algorithm>
#include <filesystem>
#include <limits>
#include <string>
#include <vector>

namespace pp::core {
namespace {

constexpr int64_t kNow = 1'761'235'200'000;
constexpr uint8_t kUnknownAlgId = 0x7f;

KeyCard KeysOf(const test::TestAccount& account) {
  return account.Card();
}

AccountCard CardOf(const test::TestAccount& account, std::vector<AccountCardDevice> devices, int64_t issued_at,
                   std::string nickname = "alice") {
  AccountCard card{
      .keys = KeysOf(account), .nickname = std::move(nickname), .devices = std::move(devices), .issued_at = issued_at};
  return SignAccountCard(card, [&account](const ByteVector& bytes) { return account.Sign(bytes); }).value();
}

AccountCard Signed(const test::TestAccount& account, AccountCard card) {
  return SignAccountCard(std::move(card), [&account](const ByteVector& bytes) { return account.Sign(bytes); }).value();
}

/** Each origin with a relay id of its own. */
std::vector<AccountCardRelay> Relays(std::initializer_list<const char*> origins) {
  std::vector<AccountCardRelay> out;
  uint8_t fill = 0x60;
  for (const char* origin : origins) {
    out.push_back(test::CardRelay(origin, fill++));
  }
  return out;
}

/** A typed key of `size` raw bytes of `fill`, as a card carries it. */
std::string TypedFill(const pp::crypto::BlobKind kind, size_t size, uint8_t fill) {
  return WriteTypedBlobB64(kind, ByteVector(size, fill)).value();
}

std::string WithFirstByte(const std::string& b64, const uint8_t first) {
  ByteVector bytes = Base64Decode(b64).value();
  bytes[0] = first;
  return Base64Encode(bytes);
}

pp::ExtArea Entry(const uint16_t type) {
  return pp::ExtArea::FromEntries({{.type = type, .value = {0x01, 0x02, 0x03}}}).value();
}

// Version 5's bytes, computed independently with a struct script: account key 0x01 ‖ 1952 x 0x42, KEM
// 0x01 ‖ 1184 x 0x43, devices (0x01 ‖ 1952 x 0x01, 0x01 ‖ 1184 x 0x02) and (0x01 ‖ 1952 x 0x03, 0x01 ‖ 1184 x 0x04)
// listed out of PeerId order, nickname "alice", relays relay.example.org (relay id 32 x 0x42) then www.brief.global (32
// x 0x01) in list order, initiation_floor 250, issued_at 1761235200000, an empty area (and one entry 0x0101 = 010203).
TEST(AccountCardSignBytesTest, MatchTheGoldenVector) {
  AccountCard card{
      .keys = KeyCard{.signing_public_key_b64 = TypedFill(pp::crypto::BlobKind::kSignaturePublicKey, 1952, 0x42),
                      .kem_public_key_b64 = TypedFill(pp::crypto::BlobKind::kKemPublicKey, 1184, 0x43)},
      .nickname = "alice",
      .devices = {{.peer_id = "QmeKYz9h9AozszFqAkRzwxx4xGheEMYRVrLHuh7EMG7Bie",
                   .signing_public_key_b64 = TypedFill(pp::crypto::BlobKind::kSignaturePublicKey, 1952, 0x01),
                   .kem_public_key_b64 = TypedFill(pp::crypto::BlobKind::kKemPublicKey, 1184, 0x02)},
                  {.peer_id = "QmbSD2vbEJTdL9PW5w5mr3pak9EYyoiYfiqCPJJ6AxJBig",
                   .signing_public_key_b64 = TypedFill(pp::crypto::BlobKind::kSignaturePublicKey, 1952, 0x03),
                   .kem_public_key_b64 = TypedFill(pp::crypto::BlobKind::kKemPublicKey, 1184, 0x04)}},
      .relays = {test::CardRelay("https://relay.example.org/api/relay", 0x42),
                 test::CardRelay("https://www.brief.global/api/relay", 0x01)},
      .initiation_floor = 250,
      .issued_at = 1761235200000};
  const ByteVector bytes = AccountCardSignBytes(card);
  ASSERT_EQ(bytes.size(), 9797u);
  EXPECT_EQ(Sha256Hex(std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size())),
            "de85f649dcfa2aec66ff026f82052f6e7cd3b3a3a932d2e17c60e832ff176fcf");
  EXPECT_EQ(SignedBytesVersion(bytes), std::optional<uint8_t>(5));
  AccountCard swapped = card;
  std::swap(swapped.relays[0], swapped.relays[1]);
  EXPECT_NE(AccountCardSignBytes(swapped), bytes) << "the preferred relay is signed as the first";
  AccountCard other_relay = card;
  other_relay.relays[0].relay_id = test::RelayIdOf(0x07);
  EXPECT_NE(AccountCardSignBytes(other_relay), bytes) << "each relay's relay id is signed";
  card.ext = Entry(0x0101);
  const ByteVector with_entry = AccountCardSignBytes(card);
  ASSERT_EQ(with_entry.size(), 9806u);
  EXPECT_EQ(Sha256Hex(std::string_view(reinterpret_cast<const char*>(with_entry.data()), with_entry.size())),
            "db3f3b0af6596756567bd1cc04d065475a9cd3e63c21714985ee1f304619f858")
      << "the area is the last field";
}

TEST(AccountCardTest, RelaysAndFloorAreSignedAndRoundTrip) {
  const test::TestAccount alice = test::TestAccount::Make();
  AccountCard card = CardOf(alice, test::Devices({"QmPhone"}), kNow);
  card.relays = Relays({"https://relay.example.org/api/relay", "https://www.example.net/api/relay"});
  card.initiation_floor = 500;
  card = Signed(alice, card);
  ASSERT_TRUE(VerifyAccountCard(card, kNow));
  const Object json = AccountCardToJson(card);
  const Array* relays = json.getArray("relays");
  ASSERT_TRUE(relays && relays->elements.size() == 2);
  const Object* first = asObject(relays->elements[0]);
  ASSERT_NE(first, nullptr);
  EXPECT_EQ(first->getString("relay_id"), test::RelayIdOf(0x60).ToString()) << "`relay:` and base64url";
  EXPECT_FALSE(first->contains("peer_id"));
  auto decoded = AccountCardFromJson(json);
  ASSERT_TRUE(decoded) << decoded.error().message;
  EXPECT_EQ(*decoded, card);

  AccountCard cheaper = card;
  cheaper.initiation_floor = 0;
  EXPECT_FALSE(VerifyAccountCard(cheaper, kNow)) << "a floor the account did not sign";
  AccountCard reordered = card;
  std::swap(reordered.relays[0], reordered.relays[1]);
  EXPECT_FALSE(VerifyAccountCard(reordered, kNow)) << "another preferred relay";
  AccountCard dropped = card;
  dropped.relays.pop_back();
  EXPECT_FALSE(VerifyAccountCard(dropped, kNow));
}

TEST(AccountCardTest, TheJsonIsVersion5WithTypedKeysAndTheBindingBlob) {
  const test::TestAccount alice = test::TestAccount::Make();
  const Object json = AccountCardToJson(CardOf(alice, test::Devices({"QmPhone"}), kNow));
  EXPECT_EQ(json.getIf<int64_t>("card_version"), 5);
  EXPECT_FALSE(json.contains("ext_b64")) << "an empty area is left out";
  EXPECT_FALSE(json.contains("kem_binding_signature_b64"));
  for (const char* key : {"signing_public_key_b64", "kem_public_key_b64", "card_signature_b64"}) {
    auto bytes = Base64Decode(json.getString(key).value_or(""));
    ASSERT_TRUE(bytes && !bytes->empty()) << key;
    EXPECT_EQ((*bytes)[0], 1) << key << " is typed: ml-dsa-65 / ml-kem-768";
  }
  EXPECT_EQ(Base64Decode(json.getString("kem_binding_b64").value_or("")).value()[0], 2) << "the binding blob's version";
  const Object* device = asObject(json.getArray("devices")->elements[0]);
  EXPECT_EQ(Base64Decode(device->getString("signing_public_key_b64").value_or("")).value().size(), 1953u);
  EXPECT_EQ(Base64Decode(device->getString("kem_public_key_b64").value_or("")).value().size(), 1185u);
}

TEST(AccountCardTest, AnotherVersionOrAMissingFieldIsRefused) {
  const test::TestAccount alice = test::TestAccount::Make();
  const Object json = AccountCardToJson(CardOf(alice, test::Devices({"QmPhone"}), kNow));
  for (const int64_t version : {2, 3, 4}) {
    Object other = json;
    other.set("card_version", version);
    auto read = AccountCardFromJson(other);
    ASSERT_FALSE(read) << "version " << version << " is refused (no bridges)";
    EXPECT_FALSE(AppError::IsNewerFormat(read.error())) << "an older app's card is not 'update needed'";
  }
  for (const char* field : {"relays", "initiation_floor", "kem_binding_b64", "card_signature_b64"}) {
    Object missing = json;
    missing.erase(field);
    EXPECT_FALSE(AccountCardFromJson(missing)) << field;
  }
  Object no_relay_id = json;
  Object relay;
  relay.set("origin", std::string("https://a.example"));
  no_relay_id.set("relays", ArrayValue({ObjectValue(relay)}));
  EXPECT_FALSE(AccountCardFromJson(no_relay_id)) << "a relay without its relay_id";
  Object peer_id = json;
  relay.set("peer_id", std::string("QmeKYz9h9AozszFqAkRzwxx4xGheEMYRVrLHuh7EMG7Bie"));
  peer_id.set("relays", ArrayValue({ObjectValue(relay)}));
  EXPECT_FALSE(AccountCardFromJson(peer_id)) << "card v4's relay entry";
  for (const char* not_a_relay_id : {"QmeKYz9h9AozszFqAkRzwxx4xGheEMYRVrLHuh7EMG7Bie", "relay:", "relay:abc"}) {
    Object bad = json;
    Object row;
    row.set("origin", std::string("https://a.example"));
    row.set("relay_id", std::string(not_a_relay_id));
    bad.set("relays", ArrayValue({ObjectValue(row)}));
    EXPECT_FALSE(AccountCardFromJson(bad)) << not_a_relay_id;
  }
}

// The receiver's order: version, then fields, then algorithm ids, then the
// signature, then critical entries — "update needed" never for an unverified critical entry, never as a forgery.
TEST(AccountCardTest, TheReceiversOrder) {
  const test::TestAccount alice = test::TestAccount::Make();
  const AccountCard card = CardOf(alice, test::Devices({"QmPhone"}), kNow);
  const Object json = AccountCardToJson(card);
  const auto verdict = [](const Object& received) { return ReceiveAccountCard(received, kNow).verdict; };
  EXPECT_EQ(verdict(json), SignedVerdict::Accepted);

  Object newer = json;
  newer.set("card_version", int64_t{6});
  newer.erase("relays"); // a newer card's fields are not read
  EXPECT_EQ(verdict(newer), SignedVerdict::NeedsUpdate);
  EXPECT_TRUE(IsNewerAccountCard(newer));
  EXPECT_TRUE(AppError::IsNewerFormat(AccountCardFromJson(newer).error()));
  Object older = json;
  older.set("card_version", int64_t{4});
  EXPECT_EQ(verdict(older), SignedVerdict::Older);
  EXPECT_FALSE(IsNewerAccountCard(older));
  Object none = json;
  none.erase("card_version");
  EXPECT_EQ(verdict(none), SignedVerdict::Older);

  Object bad_area = json;
  bad_area.set("ext_b64", std::string("AAA=")); // two bytes: too few for an entry's header
  EXPECT_EQ(verdict(bad_area), SignedVerdict::Malformed);

  // An unknown algorithm id anywhere (the account's keys, a device's, the signature): update needed, before verifying.
  for (const char* key : {"signing_public_key_b64", "kem_public_key_b64", "card_signature_b64"}) {
    Object unknown = json;
    unknown.set(key, WithFirstByte(json.getString(key).value(), kUnknownAlgId));
    EXPECT_EQ(verdict(unknown), SignedVerdict::NeedsUpdate) << key;
    EXPECT_TRUE(IsNewerAccountCard(unknown)) << key;
  }
  AccountCard device_unknown = card;
  device_unknown.devices[0].kem_public_key_b64 = WithFirstByte(card.devices[0].kem_public_key_b64, kUnknownAlgId);
  EXPECT_EQ(verdict(AccountCardToJson(Signed(alice, device_unknown))), SignedVerdict::NeedsUpdate)
      << "a device's key of an algorithm this build does not know";

  Object forged = json;
  forged.set("nickname", std::string("mallory"));
  EXPECT_EQ(verdict(forged), SignedVerdict::Forged);

  AccountCard critical = card;
  critical.ext = Entry(0x8101);
  const Object critical_signed = AccountCardToJson(Signed(alice, critical));
  EXPECT_EQ(verdict(critical_signed), SignedVerdict::NeedsUpdate) << "signed, then not understood";
  EXPECT_FALSE(IsNewerAccountCard(critical_signed)) << "the area is read only once the card verifies";
  Object critical_unsigned = json;
  WriteExtB64(critical_unsigned, Entry(0x8101));
  EXPECT_EQ(verdict(critical_unsigned), SignedVerdict::Forged) << "an unverified card raises no 'update needed'";

  AccountCard non_critical = card;
  non_critical.ext = Entry(0x0101);
  const Object kept_json = AccountCardToJson(Signed(alice, non_critical));
  AccountCard kept;
  ASSERT_TRUE(ReceiveAccountCard(kept_json, kNow, &kept).accepted());
  EXPECT_EQ(kept.ext, Entry(0x0101)) << "an unknown non-critical entry is ignored and kept";
  EXPECT_EQ(AccountCardToJson(kept).getString("ext_b64"), kept_json.getString("ext_b64"));

  // Step 6: the key card's binding (its own order), whose key signed.
  AccountCard old_binding = card;
  old_binding.keys.kem_binding_b64 = WithFirstByte(card.keys.kem_binding_b64, 1);
  EXPECT_EQ(verdict(AccountCardToJson(old_binding)), SignedVerdict::Older);
  AccountCard newer_binding = card;
  newer_binding.keys.kem_binding_b64 = WithFirstByte(card.keys.kem_binding_b64, 3);
  EXPECT_EQ(verdict(AccountCardToJson(newer_binding)), SignedVerdict::NeedsUpdate);
}

TEST(AccountCardTest, AKeyCardChecksItsBindingAndItsAccount) {
  const test::TestAccount alice = test::TestAccount::Make();
  const test::TestAccount mallory = test::TestAccount::Make();
  const KeyCard keys = alice.Card();
  EXPECT_TRUE(VerifyKeyCard(keys));
  auto json = KeyCardToJson(keys);
  EXPECT_TRUE(json.contains("kem_binding_b64"));
  EXPECT_FALSE(json.contains("kem_binding_signature_b64"));
  auto read = KeyCardFromJson(json);
  ASSERT_TRUE(read);
  EXPECT_EQ(*read, keys);
  KeyCard claimed = mallory.Card();
  claimed.account_id = alice.account_id;
  EXPECT_FALSE(VerifyKeyCard(claimed)) << "Mallory's keys claimed for Alice";
  KeyCard raw = alice.Card();
  raw.signing_public_key_b64 = alice.SigningPublicB64();
  EXPECT_FALSE(VerifyKeyCard(raw)) << "an untyped key";
  KeyCard unknown = alice.Card();
  unknown.kem_public_key_b64 = WithFirstByte(unknown.kem_public_key_b64, kUnknownAlgId);
  auto unknown_checked = VerifyKeyCard(unknown);
  ASSERT_FALSE(unknown_checked);
  EXPECT_TRUE(AppError::IsNewerFormat(unknown_checked.error()));
}

TEST(AccountCardTest, ACardBreakingARelayBoundIsRefusedWhole) {
  const test::TestAccount alice = test::TestAccount::Make();
  const auto with = [&alice](std::vector<AccountCardRelay> relays, int64_t floor = 0) {
    AccountCard card{.keys = KeysOf(alice),
                     .devices = test::Devices({"QmPhone"}),
                     .relays = std::move(relays),
                     .initiation_floor = floor,
                     .issued_at = kNow};
    return Signed(alice, std::move(card));
  };
  EXPECT_TRUE(VerifyAccountCard(with({}), kNow)) << "an empty list: the mesh only";
  EXPECT_TRUE(VerifyAccountCard(with(Relays({"https://a.example", "https://b.example:8443/x",
                                             "https://relay.example.org/api/relay", "https://[::1]:8443/r"})),
                                kNow));
  const std::string longest = "https://" + std::string(kMaxCardRelayOriginBytes - 8, 'a');
  EXPECT_TRUE(VerifyAccountCard(with({test::CardRelay(longest, 0x42)}), kNow));

  const std::vector<std::vector<AccountCardRelay>> refused = {
      Relays({"https://r0.example", "https://r1.example", "https://r2.example", "https://r3.example",
              "https://r4.example"}),
      {test::CardRelay(longest + "a", 0x42)},
      Relays({"http://a.example"}),
      Relays({"wss://a.example"}),
      Relays({"https:a.example"}),
      Relays({"/api/relay"}),
      Relays({"https://"}),
      Relays({"https://a.example/x?y=1"}),
      Relays({"https://a.example/x#frag"}),
      Relays({"https://user:pw@a.example"}),
      Relays({"https://a.example/x "}),
      Relays({"https://a.example:port"}),
      Relays({"https://a.example:65536"}),
      Relays({"https://a.example/x", "https://A.example:443/x"}),
      Relays({"https://a.example", "https://a.example/"}),
      // Each relay names a relay id, and no two the same one.
      {AccountCardRelay{.origin = "https://a.example"}},
      {test::CardRelay("https://a.example", 0x42), test::CardRelay("https://b.example", 0x42)},
  };
  for (const auto& relays : refused) {
    EXPECT_FALSE(VerifyAccountCard(with(relays), kNow)) << (relays.empty() ? "" : relays.back().origin);
  }
  EXPECT_FALSE(VerifyAccountCard(with({}, -1), kNow)) << "a negative floor";
  EXPECT_FALSE(VerifyAccountCard(with({}, kMaxCardInitiationFloor + 1), kNow)) << "beyond what the relay reads";
  EXPECT_TRUE(VerifyAccountCard(with({}, kMaxCardInitiationFloor), kNow));
}

TEST(AccountCardTest, TheAccountsOwnCardVerifiesAndRoundTrips) {
  const test::TestAccount alice = test::TestAccount::Make();
  const AccountCard card = CardOf(alice, test::Devices({"QmPhone", "QmLaptop"}), kNow);
  EXPECT_TRUE(VerifyAccountCard(card, kNow));
  auto decoded = AccountCardFromJson(AccountCardToJson(card));
  ASSERT_TRUE(decoded) << decoded.error().message;
  EXPECT_EQ(*decoded, card);
  EXPECT_TRUE(VerifyAccountCard(*decoded, kNow));
}

TEST(AccountCardTest, AnythingTheAccountDidNotSignIsRefused) {
  const test::TestAccount alice = test::TestAccount::Make();
  const test::TestAccount mallory = test::TestAccount::Make();
  const AccountCard card = CardOf(alice, test::Devices({"QmPhone"}), kNow);

  AccountCard added_device = card;
  added_device.devices.push_back(test::NamedDevice("QmMallory").Entry());
  EXPECT_FALSE(VerifyAccountCard(added_device, kNow)) << "a device the account did not list";
  AccountCard renamed = card;
  renamed.nickname = "bob";
  EXPECT_FALSE(VerifyAccountCard(renamed, kNow));
  AccountCard other_kem = card;
  other_kem.keys.kem_public_key_b64 = mallory.TypedKemPublicB64();
  EXPECT_FALSE(VerifyAccountCard(other_kem, kNow));
  AccountCard claimed = CardOf(mallory, test::Devices({"QmMallory"}), kNow);
  claimed.keys.account_id = alice.account_id;
  EXPECT_FALSE(VerifyAccountCard(claimed, kNow)) << "Mallory's card claimed for Alice";
  EXPECT_EQ(ReceiveAccountCard(AccountCardToJson(claimed), kNow).verdict, SignedVerdict::Forged);

  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, test::Devices({"QmA", "QmA"}), kNow), kNow)) << "duplicate device";
  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, test::Devices({"QmA"}), kNow + kAccountCardClockSkewMs + 1), kNow))
      << "from the future";
  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, {}, kNow), kNow)) << "no device";
  std::vector<AccountCardDevice> many;
  for (size_t i = 0; i <= kMaxAccountCardDevices; ++i) {
    many.push_back(test::NamedDevice("Qm" + std::to_string(i)).Entry());
  }
  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, many, kNow), kNow)) << "more than the cap";
  // A device must be the one its keys say: a PeerId that is not its signing key's, signed or not, is refused.
  AccountCardDevice posing = test::NamedDevice("QmA").Entry();
  posing.peer_id = test::PeerIdOf("QmB");
  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, {posing}, kNow), kNow)) << "a PeerId that is not its key's";
  AccountCardDevice bad_kem = test::NamedDevice("QmA").Entry();
  bad_kem.kem_public_key_b64 = Base64Encode(ByteVector(16, 1));
  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, {bad_kem}, kNow), kNow)) << "a device KEM key of the wrong size";
  AccountCardDevice untyped = test::NamedDevice("QmA").Entry();
  untyped.signing_public_key_b64 = Base64Encode(test::NamedDevice("QmA").signing_public);
  EXPECT_FALSE(VerifyAccountCard(CardOf(alice, {untyped}, kNow), kNow)) << "a device's raw (untyped) key";
}

TEST(AccountCardTest, EveryDeviceKeyIsSigned) {
  const test::TestAccount alice = test::TestAccount::Make();
  const AccountCard card = CardOf(alice, test::Devices({"QmPhone"}), kNow);
  AccountCard other_device_kem = card;
  other_device_kem.devices[0].kem_public_key_b64 = test::TypedKemB64(test::NamedDevice("QmLaptop").kem_public);
  EXPECT_FALSE(VerifyAccountCard(other_device_kem, kNow)) << "a device's KEM key swapped";
  const AccountCardDevice* phone = FindCardDevice(card, test::PeerIdOf("QmPhone"));
  ASSERT_NE(phone, nullptr);
  EXPECT_EQ(RawKemPublicKey(phone->kem_public_key_b64).value(), test::NamedDevice("QmPhone").kem_public)
      << "the raw key HybridKem takes";
  EXPECT_EQ(FindCardDevice(card, test::PeerIdOf("QmLaptop")), nullptr);
}

TEST(AccountCardTest, DeviceOrderDoesNotChangeTheSignature) {
  const test::TestAccount alice = test::TestAccount::Make();
  AccountCard card = CardOf(alice, test::Devices({"QmB", "QmA"}), kNow);
  std::swap(card.devices[0], card.devices[1]);
  EXPECT_TRUE(VerifyAccountCard(card, kNow));
}

TEST(PeerCardMergeTest, TheNewestCardIsTheDeviceList) {
  const test::TestAccount alice = test::TestAccount::Make();
  PeerCardRecord known =
      MergeAccountCard(std::nullopt, CardOf(alice, test::Devices({"QmPhone"}), kNow, "alice"), "envelope");
  // The newer card is the account's list now: the laptop in, the phone gone.
  known = MergeAccountCard(known, CardOf(alice, test::Devices({"QmLaptop"}), kNow + 10, "Alice L."), "device");
  EXPECT_EQ(known.devices, (std::vector<std::string>{test::PeerIdOf("QmLaptop")}));
  EXPECT_EQ(known.nickname, "Alice L.");
  EXPECT_EQ(known.issued_at, kNow + 10);
  // An older card changes nothing.
  known = MergeAccountCard(known, CardOf(alice, test::Devices({"QmTablet"}), kNow - 10, "old"), "contact_card");
  EXPECT_EQ(known.devices, (std::vector<std::string>{test::PeerIdOf("QmLaptop")}));
  EXPECT_EQ(known.nickname, "Alice L.");
  ASSERT_TRUE(known.newest_card);
  EXPECT_EQ(known.newest_card->issued_at, kNow + 10);
}

TEST(PeerCardMergeTest, TheNewestCardsRelaysAndFloorAreTheAccounts) {
  const test::TestAccount alice = test::TestAccount::Make();
  const auto card = [&alice](int64_t issued_at, const char* relay, int64_t floor) {
    return Signed(alice, AccountCard{.keys = KeysOf(alice),
                                     .devices = test::Devices({"QmPhone"}),
                                     .relays = Relays({relay}),
                                     .initiation_floor = floor,
                                     .issued_at = issued_at});
  };
  PeerCardRecord known = MergeAccountCard(std::nullopt, card(kNow, "https://a.example", 0), "envelope");
  known = MergeAccountCard(known, card(kNow + 10, "https://b.example", 300), "device");
  EXPECT_EQ(KeptRelays(known), Relays({"https://b.example"}));
  EXPECT_EQ(KeptInitiationFloor(known), 300);
  known = MergeAccountCard(known, card(kNow - 10, "https://old.example", 5), "contact_card");
  EXPECT_EQ(KeptRelays(known), Relays({"https://b.example"})) << "an older card changes nothing";
  EXPECT_EQ(KeptInitiationFloor(known), 300);
  // Kept as stored and read back (the store keeps the record's JSON).
  auto reread = PeerCardRecordFromJson(PeerCardRecordToJson(known));
  ASSERT_TRUE(reread);
  EXPECT_EQ(KeptRelays(*reread), Relays({"https://b.example"}));
  EXPECT_EQ(KeptInitiationFloor(*reread), 300);
  // Only a key card known: no word on either.
  const PeerCardRecord keys_only = MergeKeyCard(std::nullopt, KeysOf(alice), "directory");
  EXPECT_TRUE(KeptRelays(keys_only).empty());
  EXPECT_FALSE(KeptInitiationFloor(keys_only));
}

// The proven devices are kept with the row: a row without them (written before them, or by a writer that drops what it
// does not know) reads as proving none, and a row is read as proving only devices it lists, each once.
TEST(PeerCardMergeTest, TheProvenDevicesAreKeptWithTheRowAndOptional) {
  const test::TestAccount alice = test::TestAccount::Make();
  const std::string phone = test::PeerIdOf("QmPhone");
  PeerCardRecord known = MergeAccountCard(std::nullopt, CardOf(alice, test::Devices({"QmPhone"}), kNow), "envelope");
  EXPECT_FALSE(PeerCardRecordToJson(known).contains("proven_devices")) << "none proven: no field";
  known.proven_devices = {phone};
  Object json = PeerCardRecordToJson(known);
  auto reread = PeerCardRecordFromJson(json);
  ASSERT_TRUE(reread);
  EXPECT_EQ(*reread, known);

  json.erase("proven_devices");
  auto dropped = PeerCardRecordFromJson(json);
  ASSERT_TRUE(dropped);
  EXPECT_TRUE(dropped->proven_devices.empty());
  EXPECT_EQ(dropped->devices, known.devices) << "the rest of the row reads as before";

  Object later = PeerCardRecordToJson(known);
  later.set("a_field_from_later", "x");
  auto tolerant = PeerCardRecordFromJson(later);
  ASSERT_TRUE(tolerant) << "a reader keeps reading a row with a field it does not know (as one before this field did)";
  EXPECT_EQ(*tolerant, known);

  json.set("proven_devices", ArrayValue({Value(phone), Value(phone), Value(test::PeerIdOf("QmTablet")), Value(7)}));
  auto odd = PeerCardRecordFromJson(json);
  ASSERT_TRUE(odd);
  EXPECT_EQ(odd->proven_devices, (std::vector<std::string>{phone})) << "listed devices only, once";
}

TEST(PeerCardMergeTest, AnUndatedKeyCardDoesNotOverrideASignedCard) {
  const test::TestAccount alice = test::TestAccount::Make();
  const test::TestAccount other = test::TestAccount::Make();
  PeerCardRecord known = MergeAccountCard(std::nullopt, CardOf(alice, test::Devices({"QmPhone"}), kNow), "envelope");
  KeyCard different = KeysOf(alice);
  different.kem_public_key_b64 = other.TypedKemPublicB64(); // shape only: merging trusts checked input
  EXPECT_TRUE(SameKeys(MergeKeyCard(known, different, "directory").keys, KeysOf(alice)));
  // With only key cards known, the latest one is taken.
  PeerCardRecord keys_only = MergeKeyCard(std::nullopt, KeysOf(alice), "directory");
  EXPECT_EQ(MergeKeyCard(keys_only, different, "directory").keys, different);
}

TEST(PeerCardsTest, KeepsOnlyCheckedCardsAndTheNewest) {
  InMemoryPeerCards cards; // that the cards survive a restart is the app storage's (peer_card_store_contract_test)
  const test::TestAccount alice = test::TestAccount::Make();
  const test::TestAccount mallory = test::TestAccount::Make();
  {
    PeerCards& store = cards;
    KeyCard forged = KeysOf(alice);
    forged.kem_public_key_b64 = mallory.TypedKemPublicB64();
    EXPECT_FALSE(store.AddKeyCard(forged, "directory"));
    AccountCard tampered = CardOf(alice, test::Devices({"QmPhone"}), kNow);
    tampered.devices.push_back(test::NamedDevice("QmMallory").Entry());
    EXPECT_FALSE(store.AddAccountCard(tampered, kNow, "envelope"));
    EXPECT_FALSE(store.Get(alice.account_id).value().has_value());

    ASSERT_TRUE(store.AddKeyCard(KeysOf(alice), "directory"));
    ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow), kNow, "envelope"));
    ASSERT_TRUE(
        store.AddAccountCard(CardOf(alice, test::Devices({"QmLaptop", "QmPhone"}), kNow + 1), kNow + 1, "device"));
  }
  PeerCards& reopened = cards;
  auto found = reopened.Get(alice.account_id);
  ASSERT_TRUE(found && found->has_value());
  EXPECT_TRUE(SameKeys((*found)->keys, KeysOf(alice)));
  EXPECT_EQ((*found)->devices, (std::vector<std::string>{test::PeerIdOf("QmLaptop"), test::PeerIdOf("QmPhone")}));
  EXPECT_EQ(reopened.List().value().size(), 1u);
}

// A card that names a device the kept one did not (a device linked or restored since) says so, with the account: what
// was sent to the old list (a grant among it) never reached that device.
TEST(PeerCardsTest, ANewerCardWithANewDeviceSaysWhichAccountGainedOne) {
  InMemoryPeerCards cards;
  PeerCards& store = cards;
  const test::TestAccount alice = test::TestAccount::Make();
  std::vector<std::string> gained;
  store.SetOnDevicesAdded([&gained](const std::string& account) { gained.push_back(account); });
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow), kNow + 10, "envelope"));
  EXPECT_TRUE(gained.empty()) << "the first card: nothing was sent to any list of it yet";
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow + 1), kNow + 10, "envelope"));
  EXPECT_TRUE(gained.empty()) << "newer, the same devices";
  ASSERT_TRUE(
      store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop"}), kNow + 2), kNow + 10, "envelope"));
  EXPECT_EQ(gained, (std::vector<std::string>{alice.account_id}));
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmLaptop"}), kNow + 3), kNow + 10, "envelope"));
  EXPECT_EQ(gained.size(), 1u) << "a device gone is no new device";
  store.SetOnDevicesAdded(nullptr);
}

// A card that no longer names a device the kept one did (a device taken out: lost, stolen, unlinked) says which, with
// the account: what its devices share, a live call's key among it, is still known to that device.
TEST(PeerCardsTest, ANewerCardWithoutADeviceSaysWhichDevicesWentOut) {
  InMemoryPeerCards cards;
  PeerCards& store = cards;
  const test::TestAccount alice = test::TestAccount::Make();
  const std::string phone = test::PeerIdOf("QmPhone");
  const std::string laptop = test::PeerIdOf("QmLaptop");
  const std::string tablet = test::PeerIdOf("QmTablet");
  std::vector<std::pair<std::string, std::vector<std::string>>> gone;
  std::vector<std::string> order;
  store.SetOnDevicesAdded([&order](const std::string&) { order.push_back("added"); });
  store.SetOnDevicesRemoved([&](const std::string& account, const std::vector<std::string>& removed) {
    gone.emplace_back(account, removed);
    order.push_back("removed");
  });
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop", "QmTablet"}), kNow), kNow + 10,
                                   "envelope"));
  EXPECT_TRUE(gone.empty()) << "the first card takes nothing out";
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop", "QmTablet"}), kNow + 1),
                                   kNow + 10, "envelope"));
  EXPECT_TRUE(gone.empty()) << "newer, the same devices";

  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow + 2), kNow + 10, "envelope"));
  ASSERT_EQ(gone.size(), 1u);
  EXPECT_EQ(gone[0].first, alice.account_id);
  EXPECT_EQ(gone[0].second, (std::vector<std::string>{laptop, tablet})) << "every device gone, as listed";

  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop", "QmTablet"}), kNow + 1),
                                   kNow + 10, "envelope"));
  EXPECT_EQ(gone.size(), 1u) << "an older card changes nothing, so takes nothing out";
  AccountCard tampered = CardOf(alice, test::Devices({"QmPhone"}), kNow + 3);
  tampered.devices.clear();
  EXPECT_FALSE(store.AddAccountCard(tampered, kNow + 10, "envelope")) << "a card that does not verify is not kept";
  EXPECT_EQ(gone.size(), 1u);

  order.clear();
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmTablet"}), kNow + 4), kNow + 10, "envelope"));
  ASSERT_EQ(gone.size(), 2u);
  EXPECT_EQ(gone[1].second, (std::vector<std::string>{phone})) << "one in, one out: the tablet back, the phone gone";
  EXPECT_EQ(order, (std::vector<std::string>{"added", "removed"})) << "one card, both told, added first";
  store.SetOnDevicesRemoved(nullptr);
  store.SetOnDevicesAdded(nullptr);
}

// A keep that changes what is kept of an account says which account, the first card for it too (a key card, then its
// first account card): a reader of the kept devices republishes then. A card that only came another way, an older one,
// one that does not verify, or a key card under a signed card's keys changes nothing and tells nobody.
TEST(PeerCardsTest, AKeepThatChangesWhatIsKeptSaysWhichAccount) {
  InMemoryPeerCards cards;
  PeerCards& store = cards;
  const test::TestAccount alice = test::TestAccount::Make();
  std::vector<std::string> told;
  std::vector<std::string> order;
  store.SetOnKeptChanged([&](const std::string& account) {
    told.push_back(account);
    order.push_back("kept");
  });
  store.SetOnDevicesRemoved(
      [&order](const std::string&, const std::vector<std::string>&) { order.push_back("removed"); });

  ASSERT_TRUE(store.AddKeyCard(KeysOf(alice), "directory"));
  EXPECT_EQ(told, (std::vector<std::string>{alice.account_id})) << "the first card for the account";
  ASSERT_TRUE(store.AddKeyCard(KeysOf(alice), "envelope"));
  EXPECT_EQ(told.size(), 1u) << "the same keys another way";

  const AccountCard first = CardOf(alice, test::Devices({"QmPhone"}), kNow);
  ASSERT_TRUE(store.AddAccountCard(first, kNow + 10, "envelope"));
  EXPECT_EQ(told.size(), 2u) << "its first account card: the devices are known from now on";
  ASSERT_TRUE(store.AddAccountCard(first, kNow + 10, "directory"));
  EXPECT_EQ(told.size(), 2u) << "the same card another way";
  ASSERT_TRUE(store.AddKeyCard(KeysOf(alice), "contact_card"));
  EXPECT_EQ(told.size(), 2u) << "a key card does not override a signed card";

  ASSERT_TRUE(
      store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop"}), kNow + 1), kNow + 10, "envelope"));
  EXPECT_EQ(told.size(), 3u) << "a newer card with another device";
  ASSERT_TRUE(store.AddAccountCard(first, kNow + 10, "envelope"));
  EXPECT_EQ(told.size(), 3u) << "an older card changes nothing";
  AccountCard tampered = CardOf(alice, test::Devices({"QmPhone"}), kNow + 2);
  tampered.devices.clear();
  EXPECT_FALSE(store.AddAccountCard(tampered, kNow + 10, "envelope")) << "a card that does not verify is not kept";
  EXPECT_EQ(told.size(), 3u);
  EXPECT_TRUE(store.Get(alice.account_id).value().has_value());
  EXPECT_EQ(store.List().value().size(), 1u);
  EXPECT_EQ(told.size(), 3u) << "reading the kept cards tells nobody";

  order.clear();
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmLaptop"}), kNow + 3), kNow + 10, "envelope"));
  EXPECT_EQ(told, (std::vector<std::string>(4, alice.account_id)));
  EXPECT_EQ(order, (std::vector<std::string>{"removed", "kept"})) << "after the device hooks";
  store.SetOnDevicesRemoved(nullptr);
  store.SetOnKeptChanged(nullptr);
}

// A device proves it is the account's only when the newest kept card lists it, with a proof signed no earlier than
// that card (`kNow` here), strictly. A refusal keeps nothing and tells nobody; the error says which of the two it was.
struct ProvenDevices {
  InMemoryPeerCards cards;
  PeerCards& store = cards;
  test::TestAccount alice = test::TestAccount::Make();
  std::string phone = test::PeerIdOf("QmPhone");
  std::vector<std::string> told;

  ProvenDevices() {
    EXPECT_TRUE(
        store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop"}), kNow), kNow + 10, "envelope"));
    store.SetOnKeptChanged([this](const std::string& account) { told.push_back(account); });
  }
  ~ProvenDevices() { store.SetOnKeptChanged(nullptr); }
  std::vector<std::string> Proven() { return store.Get(alice.account_id).value().value().proven_devices; }
  static std::string Refusal(const Roe<void>& noted) { return noted ? std::string() : noted.error().message; }
};

TEST(PeerCardsTest, AProofSignedAtTheCardsIssueTimeProves) {
  ProvenDevices f;
  ASSERT_TRUE(f.store.NoteDeviceProven(f.alice.account_id, f.phone, kNow));
  EXPECT_EQ(f.Proven(), (std::vector<std::string>{f.phone}));
  EXPECT_EQ(f.told, (std::vector<std::string>{f.alice.account_id}));
}

TEST(PeerCardsTest, AProofSignedOneBeforeTheCardDoesNotProve) {
  ProvenDevices f;
  EXPECT_NE(ProvenDevices::Refusal(f.store.NoteDeviceProven(f.alice.account_id, f.phone, kNow - 1))
                .find("signed before the newest kept card"),
            std::string::npos);
  EXPECT_TRUE(f.Proven().empty());
  EXPECT_TRUE(f.told.empty());
}

TEST(PeerCardsTest, AProofSignedAtZeroDoesNotProve) {
  ProvenDevices f;
  EXPECT_NE(ProvenDevices::Refusal(f.store.NoteDeviceProven(f.alice.account_id, f.phone, 0))
                .find("signed before the newest kept card"),
            std::string::npos);
  EXPECT_TRUE(f.Proven().empty());
  EXPECT_TRUE(f.told.empty());
}

TEST(PeerCardsTest, AProofSignedAtTheLatestTimeProves) {
  ProvenDevices f;
  ASSERT_TRUE(f.store.NoteDeviceProven(f.alice.account_id, f.phone, std::numeric_limits<int64_t>::max()));
  EXPECT_EQ(f.Proven(), (std::vector<std::string>{f.phone}));
  EXPECT_EQ(f.told.size(), 1u);
}

TEST(PeerCardsTest, OnlyADeviceTheNewestCardListsCanProve) {
  ProvenDevices f;
  const auto refused = [&f](const std::string& account, const std::string& device) {
    return ProvenDevices::Refusal(f.store.NoteDeviceProven(account, device, kNow)).find("does not list the device") !=
           std::string::npos;
  };
  EXPECT_TRUE(refused(f.alice.account_id, test::PeerIdOf("QmTablet")));
  EXPECT_TRUE(refused(f.alice.account_id, ""));
  const test::TestAccount bob = test::TestAccount::Make();
  EXPECT_TRUE(refused(bob.account_id, f.phone)) << "no card kept for the account";
  ASSERT_TRUE(f.store.AddKeyCard(KeysOf(bob), "directory"));
  EXPECT_TRUE(refused(bob.account_id, f.phone)) << "a key card lists no device";
  EXPECT_TRUE(f.Proven().empty());
  EXPECT_EQ(f.told, (std::vector<std::string>{bob.account_id})) << "only bob's key card was a keep";
}

TEST(PeerCardsTest, ADeviceProvenAgainChangesNothing) {
  ProvenDevices f;
  ASSERT_TRUE(f.store.NoteDeviceProven(f.alice.account_id, f.phone, kNow));
  ASSERT_TRUE(f.store.NoteDeviceProven(f.alice.account_id, f.phone, kNow + 5));
  EXPECT_EQ(f.Proven(), (std::vector<std::string>{f.phone}));
  EXPECT_EQ(f.told.size(), 1u);
  const std::string laptop = test::PeerIdOf("QmLaptop");
  ASSERT_TRUE(f.store.NoteDeviceProven(f.alice.account_id, laptop, kNow));
  std::vector<std::string> both{f.phone, laptop};
  std::sort(both.begin(), both.end());
  EXPECT_EQ(f.Proven(), both);
  EXPECT_EQ(f.told.size(), 2u);
}

// A proof that names its card proves only under the newest kept card, exactly: the two numbers are the card's own,
// so no device's clock meets another's.
TEST(PeerCardsTest, AProofNamingTheNewestKeptCardProves) {
  ProvenDevices f;
  ASSERT_TRUE(f.store.NoteDeviceProvenForCard(f.alice.account_id, f.phone, kNow));
  EXPECT_EQ(f.Proven(), (std::vector<std::string>{f.phone}));
  EXPECT_EQ(f.told, (std::vector<std::string>{f.alice.account_id}));
}

TEST(PeerCardsTest, AProofNamingAnotherCardDoesNotProve) {
  ProvenDevices f;
  const auto refusal = [&f](const int64_t card_issued_at) {
    return ProvenDevices::Refusal(f.store.NoteDeviceProvenForCard(f.alice.account_id, f.phone, card_issued_at));
  };
  EXPECT_NE(refusal(kNow - 1).find("names an older card"), std::string::npos) << "one before";
  EXPECT_NE(refusal(0).find("names an older card"), std::string::npos) << "zero";
  EXPECT_NE(refusal(std::numeric_limits<int64_t>::min()).find("names an older card"), std::string::npos);
  EXPECT_NE(refusal(kNow + 1).find("names a card not kept"), std::string::npos) << "one after";
  EXPECT_NE(refusal(std::numeric_limits<int64_t>::max()).find("names a card not kept"), std::string::npos);
  EXPECT_TRUE(f.Proven().empty());
  EXPECT_TRUE(f.told.empty());

  ASSERT_TRUE(
      f.store.AddAccountCard(CardOf(f.alice, test::Devices({"QmPhone", "QmLaptop"}), kNow + 1), kNow + 10, "envelope"));
  ASSERT_TRUE(f.store.NoteDeviceProvenForCard(f.alice.account_id, f.phone, kNow + 1))
      << "once that card is kept, the proof that names it proves";
  EXPECT_EQ(f.Proven(), (std::vector<std::string>{f.phone}));
}

TEST(PeerCardsTest, AProofNamingACardThatListsAnotherDeviceDoesNotProve) {
  ProvenDevices f;
  EXPECT_NE(
      ProvenDevices::Refusal(f.store.NoteDeviceProvenForCard(f.alice.account_id, test::PeerIdOf("QmTablet"), kNow))
          .find("does not list the device"),
      std::string::npos);
  EXPECT_TRUE(f.Proven().empty());
}

// A newer card that leaves a device out drops its proof, and a still newer one that lists it again does not bring the
// proof back: the device proves itself again. The same card again, an older card or a key card keep the proofs.
TEST(PeerCardsTest, ACardThatLeavesADeviceOutDropsItsProof) {
  InMemoryPeerCards cards;
  PeerCards& store = cards;
  const test::TestAccount alice = test::TestAccount::Make();
  const std::string phone = test::PeerIdOf("QmPhone");
  const std::string laptop = test::PeerIdOf("QmLaptop");
  const auto proven = [&store, &alice] { return store.Get(alice.account_id).value().value().proven_devices; };

  const AccountCard first = CardOf(alice, test::Devices({"QmPhone", "QmLaptop"}), kNow);
  ASSERT_TRUE(store.AddAccountCard(first, kNow + 10, "envelope"));
  ASSERT_TRUE(store.NoteDeviceProven(alice.account_id, phone, kNow));
  ASSERT_TRUE(store.NoteDeviceProven(alice.account_id, laptop, kNow));
  ASSERT_TRUE(store.AddAccountCard(first, kNow + 10, "directory"));
  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow - 1), kNow + 10, "envelope"));
  ASSERT_TRUE(store.AddKeyCard(KeysOf(alice), "contact_card"));
  EXPECT_EQ(proven().size(), 2u) << "the same card, an older one, a key card: the proofs stay";

  ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow + 1), kNow + 10, "envelope"));
  EXPECT_EQ(proven(), (std::vector<std::string>{phone})) << "the laptop left the card, and its proof with it";
  ASSERT_TRUE(
      store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone", "QmLaptop"}), kNow + 2), kNow + 10, "envelope"));
  EXPECT_EQ(proven(), (std::vector<std::string>{phone})) << "listed again: not proven until it proves itself again";
  EXPECT_NE(store.NoteDeviceProven(alice.account_id, laptop, kNow + 1).error().message.find("signed before"),
            std::string::npos)
      << "a proof from before the card that lists it again does not count";
  EXPECT_NE(store.NoteDeviceProvenForCard(alice.account_id, laptop, kNow).error().message.find("names an older card"),
            std::string::npos)
      << "nor one naming the first card, which listed it too";
  ASSERT_TRUE(store.NoteDeviceProven(alice.account_id, laptop, kNow + 2));
  EXPECT_EQ(proven().size(), 2u);
}

TEST(PeerCardsTest, ARestoredFloorRefusesOlderCardsAndIsBackedUp) {
  InMemoryPeerCards cards; // that the cards survive a restart is the app storage's (peer_card_store_contract_test)
  const test::TestAccount alice = test::TestAccount::Make();
  const test::TestAccount bob = test::TestAccount::Make();
  {
    PeerCards& store = cards;
    int newer = 0;
    store.SetOnNewerCard([&newer]() { ++newer; });
    // Restored: the account locker knew Alice's card issued at kNow + 5 (her stolen phone taken out by then).
    ASSERT_TRUE(store.RaiseFloors({{alice.account_id, kNow + 5}}));
    ASSERT_TRUE(store.RaiseFloors({{alice.account_id, kNow + 1}})) << "a lower floor changes nothing";
    EXPECT_EQ(store.Floor(alice.account_id).value(), kNow + 5);
    EXPECT_EQ(store.Floor(bob.account_id).value(), 0);

    EXPECT_FALSE(
        store.AddAccountCard(CardOf(alice, test::Devices({"QmStolen", "QmPhone"}), kNow), kNow + 10, "envelope"))
        << "an older card listing the stolen phone";
    EXPECT_FALSE(store.Get(alice.account_id).value().has_value());
    ASSERT_TRUE(store.AddAccountCard(CardOf(alice, test::Devices({"QmPhone"}), kNow + 5), kNow + 10, "envelope"));
    ASSERT_TRUE(store.AddAccountCard(CardOf(bob, test::Devices({"QmBob"}), kNow + 2), kNow + 10, "envelope"));
    EXPECT_EQ(newer, 2) << "each newer card republishes the locker";
    ASSERT_TRUE(store.AddAccountCard(CardOf(bob, test::Devices({"QmBob"}), kNow + 2), kNow + 10, "envelope"));
    EXPECT_EQ(newer, 2) << "the same card again is not newer";
  }
  PeerCards& reopened = cards;
  std::vector<PeerCardFloor> newest = reopened.NewestKnown().value();
  std::sort(newest.begin(), newest.end(),
            [](const PeerCardFloor& x, const PeerCardFloor& y) { return x.account_id < y.account_id; });
  std::vector<PeerCardFloor> expected{{alice.account_id, kNow + 5}, {bob.account_id, kNow + 2}};
  std::sort(expected.begin(), expected.end(),
            [](const PeerCardFloor& x, const PeerCardFloor& y) { return x.account_id < y.account_id; });
  EXPECT_EQ(newest, expected);
}

} // namespace
} // namespace pp::core
