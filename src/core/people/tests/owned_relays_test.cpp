// The account card's `owned_relays` entry (pp-specs contracts/relay/CARD_ENTRIES.md § owned_relays): the account's half
// of owning a relay, `u8 n ‖ n × 32 bytes relay id`, non-critical.

#include "core/people/OwnedRelays.h"

#include "core/people/tests/TestAccount.h"

#include <gtest/gtest.h>

#include <vector>

namespace pp::core {
namespace {

using pp::ExtArea;
using test::RelayIdOf;

TEST(OwnedRelaysTest, NoEntryOwnsNone) {
  const auto relays = ReadOwnedRelays({});
  ASSERT_TRUE(relays);
  EXPECT_TRUE(relays->empty());
}

TEST(OwnedRelaysTest, TheEntryReadsBackInItsOrderAndIsNotCritical) {
  const std::vector<RelayId> relays = {RelayIdOf(0x42), RelayIdOf(0x01)};
  const ExtArea ext = WithOwnedRelays({}, relays).value();
  const ExtArea::Entry* entry = ext.Find(kOwnedRelaysEntryType);
  ASSERT_NE(entry, nullptr);
  EXPECT_FALSE(entry->IsCritical());
  ASSERT_EQ(entry->value.size(), 1u + 2 * kRelayIdBytes);
  EXPECT_EQ(entry->value[0], 2);
  EXPECT_EQ(entry->value[1], 0x42);
  EXPECT_EQ(ReadOwnedRelays(ext).value(), relays);
}

TEST(OwnedRelaysTest, OtherEntriesAreKeptAndAnEmptyListRemovesIt) {
  const ExtArea base = ExtArea::FromEntries({{.type = 0x0042, .value = {1}}}).value();
  const ExtArea with = WithOwnedRelays(base, {RelayIdOf(0x01)}).value();
  EXPECT_EQ(with.entries().size(), 2u);
  EXPECT_EQ(WithOwnedRelays(with, {}).value(), base);
}

TEST(OwnedRelaysTest, BoundsAreRefused) {
  EXPECT_FALSE(WithOwnedRelays({}, {RelayIdOf(0x01), RelayIdOf(0x01)})) << "twice";
  EXPECT_FALSE(WithOwnedRelays({}, {RelayId{}})) << "none";
  std::vector<RelayId> nine;
  for (uint8_t i = 1; i <= 9; ++i) {
    nine.push_back(RelayIdOf(i));
  }
  EXPECT_FALSE(WithOwnedRelays({}, nine));
  const auto read = [](std::vector<uint8_t> value) {
    return ReadOwnedRelays(ExtArea::FromEntries({{.type = kOwnedRelaysEntryType, .value = std::move(value)}}).value());
  };
  EXPECT_FALSE(read({0})) << "n = 0";
  EXPECT_FALSE(read({1, 0x01})) << "short";
  std::vector<uint8_t> twice{2};
  twice.insert(twice.end(), 2 * kRelayIdBytes, 0x07);
  EXPECT_FALSE(read(twice));
}

} // namespace
} // namespace pp::core
