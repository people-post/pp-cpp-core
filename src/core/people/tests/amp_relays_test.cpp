// The account card's `amp_relays` and `delivery` entries (pp-specs contracts/relay/CARD_ENTRIES.md): the relays it
// receives on over Amp, `u8 n ‖ n × (relay id ‖ u8 h ‖ h × LenUtf8 hint)`, and how contacts deliver, `u8 mode`; both
// non-critical.

#include "core/people/internal/AmpRelays.h"

#include "core/people/tests/TestAccount.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace pp::core {
namespace {

using pp::ExtArea;
using test::RelayIdOf;

const std::string kHint = "/dns4/node.example/udp/4001/quic-v1/p2p/12D3KooWExample";

ExtArea Entry(const uint16_t type, std::vector<uint8_t> value) {
  return ExtArea::FromEntries({{.type = type, .value = std::move(value)}}).value();
}

TEST(AmpRelaysTest, NoEntryListsNone) {
  const auto relays = ReadAmpRelays({});
  ASSERT_TRUE(relays);
  EXPECT_TRUE(relays->empty());
}

TEST(AmpRelaysTest, TheEntryReadsBackInItsOrderAndIsNotCritical) {
  const std::vector<AmpRelay> relays = {{.relay_id = RelayIdOf(0x42), .hints = {kHint}}, {.relay_id = RelayIdOf(0x01)}};
  const ExtArea ext = WithAmpRelays({}, relays).value();
  const ExtArea::Entry* entry = ext.Find(kAmpRelaysEntryType);
  ASSERT_NE(entry, nullptr);
  EXPECT_FALSE(entry->IsCritical());
  // u8 2 ‖ id ‖ u8 1 ‖ u64 size ‖ hint ‖ id ‖ u8 0
  ASSERT_EQ(entry->value.size(), 1 + kRelayIdBytes + 1 + 8 + kHint.size() + kRelayIdBytes + 1);
  EXPECT_EQ(entry->value[0], 2);
  EXPECT_EQ(entry->value[1], 0x42);
  EXPECT_EQ(entry->value[1 + kRelayIdBytes], 1);
  EXPECT_EQ(entry->value[1 + kRelayIdBytes + 8], kHint.size()) << "the u64 size's low byte, big-endian";
  EXPECT_EQ(entry->value.back(), 0);
  EXPECT_EQ(ReadAmpRelays(ext).value(), relays);
}

TEST(AmpRelaysTest, OtherEntriesAreKeptAndAnEmptyListRemovesIt) {
  const ExtArea base = Entry(0x0042, {1});
  const ExtArea with = WithAmpRelays(base, {{.relay_id = RelayIdOf(0x01)}}).value();
  EXPECT_EQ(with.entries().size(), 2u);
  EXPECT_EQ(WithAmpRelays(with, {}).value(), base);
}

TEST(AmpRelaysTest, BoundsAreRefused) {
  EXPECT_FALSE(WithAmpRelays({}, {{.relay_id = RelayIdOf(0x01)}, {.relay_id = RelayIdOf(0x01)}})) << "twice";
  EXPECT_FALSE(WithAmpRelays({}, {{.relay_id = RelayId{}}})) << "none";
  std::vector<AmpRelay> five;
  for (uint8_t i = 1; i <= 5; ++i) {
    five.push_back({.relay_id = RelayIdOf(i)});
  }
  EXPECT_FALSE(WithAmpRelays({}, five));
  EXPECT_FALSE(WithAmpRelays({}, {{.relay_id = RelayIdOf(0x01), .hints = {kHint, kHint, kHint, kHint, kHint}}}))
      << "five hints";
  EXPECT_FALSE(WithAmpRelays({}, {{.relay_id = RelayIdOf(0x01), .hints = {std::string(257, 'a')}}})) << "257 bytes";
  EXPECT_FALSE(WithAmpRelays({}, {{.relay_id = RelayIdOf(0x01), .hints = {""}}})) << "empty hint";

  const auto read = [](std::vector<uint8_t> value) {
    return ReadAmpRelays(Entry(kAmpRelaysEntryType, std::move(value)));
  };
  EXPECT_FALSE(read({0})) << "n = 0";
  EXPECT_FALSE(read({1, 0x01})) << "short";
  std::vector<uint8_t> one{1};
  one.insert(one.end(), kRelayIdBytes, 0x07);
  one.push_back(0);
  EXPECT_TRUE(read(one));
  one.push_back(0);
  EXPECT_FALSE(read(one)) << "a byte left over";
  std::vector<uint8_t> hint{1};
  hint.insert(hint.end(), kRelayIdBytes, 0x07);
  hint.insert(hint.end(), {1, 0, 0, 0, 0, 0, 0, 0, 9, 'a'});
  EXPECT_FALSE(read(hint)) << "a hint longer than its bytes";
}

TEST(AmpRelaysTest, DeliveryIsFirstUnlessTheEntrySaysAll) {
  EXPECT_EQ(ReadDeliveryMode({}), DeliveryMode::First);
  const ExtArea all = WithDeliveryMode({}, DeliveryMode::All).value();
  ASSERT_NE(all.Find(kDeliveryEntryType), nullptr);
  EXPECT_FALSE(all.Find(kDeliveryEntryType)->IsCritical());
  EXPECT_EQ(all.Find(kDeliveryEntryType)->value, std::vector<uint8_t>{1});
  EXPECT_EQ(ReadDeliveryMode(all), DeliveryMode::All);
  EXPECT_TRUE(WithDeliveryMode(all, DeliveryMode::First).value().entries().empty()) << "first: no entry";
  EXPECT_EQ(ReadDeliveryMode(Entry(kDeliveryEntryType, {7})), DeliveryMode::First) << "an unknown mode";
  EXPECT_EQ(ReadDeliveryMode(Entry(kDeliveryEntryType, {1, 0})), DeliveryMode::First) << "not one byte";
}

} // namespace
} // namespace pp::core
