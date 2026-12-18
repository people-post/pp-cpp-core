// The account card's `device_features` entry (pp-specs contracts/relay/CARD_ENTRIES.md § device_features): what each
// device of the account can do, `u8 n ‖ n × u32 BE`, n the card's device count, non-critical.

#include "core/people/DeviceFeatures.h"

#include <gtest/gtest.h>

#include <vector>

namespace pp::core {
namespace {

using pp::ExtArea;

AccountCard CardOf(size_t devices, const ExtArea& ext) {
  AccountCard card;
  for (size_t i = 0; i < devices; ++i) {
    card.devices.push_back({.peer_id = "device-" + std::to_string(i)});
  }
  card.ext = ext;
  return card;
}

TEST(DeviceFeaturesTest, TheEntryReadsBackInDeviceOrderAndIsNotCritical) {
  const ExtArea ext = WithDeviceFeatures({}, {0x3, 0x80000001}).value();
  const ExtArea::Entry* entry = ext.Find(kDeviceFeaturesEntryType);
  ASSERT_NE(entry, nullptr);
  EXPECT_FALSE(entry->IsCritical());
  EXPECT_EQ(entry->value, (std::vector<uint8_t>{2, 0, 0, 0, 3, 0x80, 0, 0, 1}));
  EXPECT_EQ(ReadDeviceFeatures(ext, 2), (std::vector<uint32_t>{0x3, 0x80000001}));
}

TEST(DeviceFeaturesTest, AnEntryForAnotherDeviceCountReadsAsNone) {
  const ExtArea ext = WithDeviceFeatures({}, {1, 1}).value();
  EXPECT_FALSE(ReadDeviceFeatures(ext, 3).has_value());
  EXPECT_FALSE(ReadDeviceFeatures(ext, 1).has_value());
  EXPECT_FALSE(ReadDeviceFeatures({}, 2).has_value()) << "no entry";
  const ExtArea short_value =
      ExtArea::FromEntries({{.type = kDeviceFeaturesEntryType, .value = {2, 0, 0, 0, 1}}}).value();
  EXPECT_FALSE(ReadDeviceFeatures(short_value, 2).has_value());
}

TEST(DeviceFeaturesTest, AnAccountHasAFeatureWhenEveryDeviceHasIt) {
  EXPECT_TRUE(AccountHasFeatures(CardOf(2, WithDeviceFeatures({}, {3, 1}).value()), kDeviceFeatureFileRefV2));
  EXPECT_FALSE(AccountHasFeatures(CardOf(2, WithDeviceFeatures({}, {3, 1}).value()), kDeviceFeatureFileAsk));
  EXPECT_FALSE(AccountHasFeatures(CardOf(2, WithDeviceFeatures({}, {3, 0}).value()), kDeviceFeatureFileRefV2))
      << "one device without it";
  EXPECT_FALSE(AccountHasFeatures(CardOf(3, WithDeviceFeatures({}, {3, 3}).value()), kDeviceFeatureFileRefV2))
      << "a device the entry does not count: no entry";
  EXPECT_FALSE(AccountHasFeatures(CardOf(2, {}), kDeviceFeatureFileRefV2)) << "no entry";
  EXPECT_FALSE(AccountHasFeatures(CardOf(0, {}), 0)) << "no device";
  EXPECT_TRUE(AccountHasFeatures(CardOf(1, WithDeviceFeatures({}, {0xFFFFFFFF}).value()),
                                 kDeviceFeatureFileRefV2 | kDeviceFeatureFileAsk));
}

TEST(DeviceFeaturesTest, AnEmptyListRemovesTheEntryAndOthersAreKept) {
  const ExtArea with_other = ExtArea::FromEntries({{.type = 0x0002, .value = {1}}}).value();
  const ExtArea both = WithDeviceFeatures(with_other, {1}).value();
  EXPECT_EQ(both.entries().size(), 2u);
  const ExtArea replaced = WithDeviceFeatures(both, {2}).value();
  EXPECT_EQ(ReadDeviceFeatures(replaced, 1), (std::vector<uint32_t>{2}));
  EXPECT_EQ(WithDeviceFeatures(both, {}).value(), with_other);
  EXPECT_FALSE(WithDeviceFeatures({}, std::vector<uint32_t>(256, 1))) << "more than 255 devices";
}

} // namespace
} // namespace pp::core
