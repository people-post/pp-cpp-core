#include "core/directory/DirectoryCodecs.h"
#include "core/directory/IPeopleDirectory.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <type_traits>

namespace {

// Frozen bytes: what stored contacts and the wire hold. A change here breaks a file or a peer.
const std::string kFrozenIds =
    R"({"ids":[{"kind":"account","value":"account:a","primary":true},{"kind":"peer_id","value":"12D3KooWA","primary":false}]})";
const std::string kFrozenDevices =
    R"({"endpoints":[{"peer_id":"12D3KooWA","multiaddrs":["/ip4/1.2.3.4/tcp/1/p2p/12D3KooWA"],"updated_at":99},)"
    R"({"peer_id":"12D3KooWB","multiaddrs":[],"updated_at":7,"relays":["QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"]}]})";
const std::string kFrozenIcon = R"({"url":"https://example.org/i.png","blob_id":"blob1","kind":"image/png"})";
const std::string kFrozenHit =
    R"({"hit_id":"account:x","display_name":"X","nickname":"x",)"
    R"("ids":[{"kind":"account","value":"account:x","primary":true}],)"
    R"("endpoints":[{"peer_id":"12D3KooWX","multiaddrs":["/ip4/1.2.3.4/tcp/1/p2p/12D3KooWX"],"updated_at":99}],)"
    R"("initiation_floor":55,"account_id":"account:x","icon":{"blob_id":"blob1","kind":"image/png"}})";

using namespace pp::core;
using pp::common::Array;
using pp::common::DumpJson;
using pp::common::Object;
using pp::common::TryParseObject;

Object MustParseObject(const std::string& json_utf8) {
  auto parsed = TryParseObject(json_utf8);
  EXPECT_TRUE(parsed.has_value()) << json_utf8;
  return parsed.value_or(Object{});
}

static_assert(std::is_abstract_v<IPeopleDirectory>);

// Stored contacts and the wire carry these spellings: they never change.
TEST(DirectoryCodecs, KindSpellingsAreFrozen) {
  EXPECT_EQ(ContactIdKindToString(ContactIdKind::Account), "account");
  EXPECT_EQ(ContactIdKindToString(ContactIdKind::PeerId), "peer_id");
  EXPECT_EQ(ContactIdKindToString(ContactIdKind::Blockchain), "blockchain");
  EXPECT_EQ(ContactIdKindToString(ContactIdKind::Custom), "custom");
  for (ContactIdKind kind :
       {ContactIdKind::Account, ContactIdKind::PeerId, ContactIdKind::Blockchain, ContactIdKind::Custom}) {
    EXPECT_EQ(ContactIdKindFromString(ContactIdKindToString(kind)), kind);
  }
  EXPECT_EQ(ContactIdKindFromString("something_new"), ContactIdKind::Custom);
}

TEST(DirectoryCodecs, IdsBytesAreFrozen) {
  const std::vector<ContactId> ids = {{ContactIdKind::Account, "account:a", true},
                                      {ContactIdKind::PeerId, "12D3KooWA", false}};
  Object row;
  row.set("ids", ContactIdsToJson(ids));
  EXPECT_EQ(DumpJson(row), kFrozenIds);

  std::vector<ContactId> again;
  AppendContactIdsFromJson(MustParseObject(kFrozenIds), again);
  ASSERT_EQ(again.size(), 2u);
  EXPECT_EQ(again[1].kind, ContactIdKind::PeerId);
  EXPECT_EQ(again[1].value, "12D3KooWA");
  EXPECT_TRUE(again[0].primary);
}

TEST(DirectoryCodecs, DeviceRowBytesAreFrozen) {
  const std::vector<DirectoryDevice> devices = {
      {"12D3KooWA", {"/ip4/1.2.3.4/tcp/1/p2p/12D3KooWA"}, 99, {}},
      {"12D3KooWB", {}, 7, {"QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"}}};
  Object row;
  row.set("endpoints", DirectoryEndpointsToJson(devices));
  EXPECT_EQ(DumpJson(row), kFrozenDevices);

  std::vector<DirectoryDevice> again;
  const Object parsed = MustParseObject(kFrozenDevices);
  ParseDirectoryEndpointsArray(*parsed.getArray("endpoints"), again);
  ASSERT_EQ(again.size(), 2u);
  EXPECT_EQ(again[0].updated_at, 99);
  EXPECT_EQ(again[1].relays, devices[1].relays);
  EXPECT_EQ(PreferredDirectoryDevice(again)->peer_id, "12D3KooWA");

  std::vector<ContactId> ids;
  std::vector<std::string> addresses;
  FlattenDirectoryDevices(ids, addresses, again);
  EXPECT_EQ(addresses, devices[0].multiaddrs);
}

TEST(DirectoryCodecs, IconBytesAreFrozen) {
  const ProfileIconRef icon{"https://example.org/i.png", "blob1", "image/png"};
  EXPECT_EQ(DumpJson(ProfileIconRefToJson(icon)), kFrozenIcon);
  const auto again = ProfileIconRefFromJson(MustParseObject(kFrozenIcon));
  ASSERT_TRUE(again.has_value());
  EXPECT_EQ(again->blob_id, "blob1");
  EXPECT_FALSE(ProfileIconRefFromJson(Object{}).has_value());
}

TEST(DirectoryCodecs, HitBytesAreFrozen) {
  DirectoryHit hit;
  hit.hit_id = "account:x";
  hit.display_name = "X";
  hit.nickname = "x";
  hit.account_id = "account:x";
  hit.ids = {{ContactIdKind::Account, "account:x", true}};
  hit.initiation_floor = 55;
  hit.endpoints = {{"12D3KooWX", {"/ip4/1.2.3.4/tcp/1/p2p/12D3KooWX"}, 99, {}}};
  hit.icon = ProfileIconRef{"", "blob1", "image/png"};
  EXPECT_EQ(DumpJson(DirectoryHitToJson(hit)), kFrozenHit);

  const DirectoryHit again = DirectoryHitFromJson(MustParseObject(kFrozenHit));
  EXPECT_EQ(again.hit_id, "account:x");
  EXPECT_EQ(again.account_id, hit.account_id);
  EXPECT_EQ(again.initiation_floor, 55);
  EXPECT_EQ(again.multiaddrs, hit.endpoints[0].multiaddrs);
  ASSERT_TRUE(again.icon.has_value());
  EXPECT_EQ(again.icon->blob_id, "blob1");
  // The reader adds each device's PeerId to the ids, after the row's own.
  ASSERT_EQ(again.ids.size(), 2u);
  EXPECT_EQ(again.ids[1].kind, ContactIdKind::PeerId);
  EXPECT_EQ(again.ids[1].value, "12D3KooWX");
}

/** A PeerId's text as long as the mesh's rule accepts one: `Qm` and 44 more base58 characters. */
std::string LongestPeerId(const char fill) {
  return "Qm" + std::string(44, fill);
}

std::vector<DirectoryDevice> ReadDevices(const std::string& json) {
  std::vector<DirectoryDevice> devices;
  ParseDirectoryEndpointsArray(*MustParseObject(json).getArray("endpoints"), devices);
  return devices;
}

// The codec's bound is wider than the mesh's rule (DirectoryCodecs.h): a row at the rule's limits, four names each as
// long as a PeerId's text can be, reads and writes back byte for byte.
TEST(DirectoryCodecs, ARowAtTheMeshRulesLimitsRoundTrips) {
  static_assert(kMaxDeviceRelays >= 4 && kMaxDeviceRelayBytes >= 46);
  const DirectoryDevice device{
      "12D3KooWA", {}, 5, {LongestPeerId('a'), LongestPeerId('b'), LongestPeerId('c'), LongestPeerId('d')}};
  Object row;
  row.set("endpoints", DirectoryEndpointsToJson({device}));
  const std::string bytes = DumpJson(row);

  const std::vector<DirectoryDevice> again = ReadDevices(bytes);
  ASSERT_EQ(again.size(), 1u);
  EXPECT_EQ(again[0].relays, device.relays);
  Object rewritten;
  rewritten.set("endpoints", DirectoryEndpointsToJson(again));
  EXPECT_EQ(DumpJson(rewritten), bytes);
}

// Past the bound: a name that is empty, too long or not letters and digits is dropped, and past the count the first
// ones are kept, in their order. What the mesh dials of them is its own rule's.
TEST(DirectoryCodecs, ADevicesRelaysAreReadWithinTheBound) {
  EXPECT_TRUE(IsDeviceRelayName(std::string(kMaxDeviceRelayBytes, 'z')));
  EXPECT_FALSE(IsDeviceRelayName(std::string(kMaxDeviceRelayBytes + 1, 'z')));
  EXPECT_FALSE(IsDeviceRelayName(""));
  EXPECT_FALSE(IsDeviceRelayName("/ip4/1.2.3.4/tcp/1"));
  EXPECT_FALSE(IsDeviceRelayName("Qm\xc3\xa9"));

  const std::string too_long(kMaxDeviceRelayBytes + 1, 'z');
  std::string names = R"("", "/dns/relay.example", ")" + too_long + R"(", 7)";
  std::vector<std::string> expected;
  for (int i = 0; i < 10; ++i) {
    const std::string name = "relay" + std::to_string(i);
    names += R"(, ")" + name + R"(")";
    if (expected.size() < kMaxDeviceRelays) {
      expected.push_back(name);
    }
  }
  const std::vector<DirectoryDevice> devices =
      ReadDevices(R"({"endpoints":[{"peer_id":"12D3KooWA","relays":[)" + names + "]}]}");
  ASSERT_EQ(devices.size(), 1u);
  EXPECT_EQ(devices[0].relays, expected);
}

} // namespace
