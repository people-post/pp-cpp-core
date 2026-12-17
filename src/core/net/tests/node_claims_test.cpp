#include "core/net/OrgBackendClients.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

// A mesh_node registers what it runs at the top level of register/finish; a person registers no such keys.
TEST(NodeClaimsTest, ARegistrationCarriesWhatTheNodeRunsOnlyWhenSet) {
  RegistrationPublishOpts publish;
  publish.entity_kind = "mesh_node";
  publish.amp_wire = 2;
  publish.node_version = "4.1.0";
  publish.features = {"hop_data_lane"};
  Object body;
  ApplyRegistrationPublishOpts(body, publish);
  EXPECT_EQ(body.getIf<int64_t>("amp_wire").value_or(0), 2);
  EXPECT_EQ(body.getString("node_version").value_or(""), "4.1.0");
  const Array* features = body.getArray("features");
  ASSERT_NE(features, nullptr);
  ASSERT_EQ(features->elements.size(), 1u);
  EXPECT_EQ(asString(features->elements[0]).value_or(""), "hop_data_lane");

  Object person;
  ApplyRegistrationPublishOpts(person, RegistrationPublishOpts{});
  EXPECT_FALSE(person.contains("amp_wire"));
  EXPECT_FALSE(person.contains("node_version"));
  EXPECT_FALSE(person.contains("features"));
}

// A row says what its node runs, or nothing (an older node or directory): both parse.
TEST(NodeClaimsTest, DirectoryRowsCarryWhatTheNodeSaysItRuns) {
  const std::string json = R"({"nodes": [
    {"account_id": "account:new", "amp_wire": 2, "node_version": "4.1.0", "features": ["hop_data_lane"],
     "endpoints": [{"peer_id": "QmNew", "multiaddrs": []}]},
    {"account_id": "account:old", "endpoints": [{"peer_id": "QmOld", "multiaddrs": []}]},
    {"account_id": "account:junk", "amp_wire": 99}
  ]})";
  auto hits = MeshNodeHitsFromDirectoryJson(json);
  ASSERT_TRUE(hits) << hits.error().message;
  ASSERT_EQ(hits->size(), 3u);
  EXPECT_EQ((*hits)[0].amp_wire, 2);
  EXPECT_EQ((*hits)[0].node_version, "4.1.0");
  EXPECT_EQ((*hits)[0].features, std::vector<std::string>{"hop_data_lane"});
  EXPECT_EQ((*hits)[1].amp_wire, 0) << "said nothing";
  EXPECT_TRUE((*hits)[1].node_version.empty());
  EXPECT_EQ((*hits)[2].amp_wire, 0) << "not a wire version (one nibble on the wire): taken as said nothing";
}

// A row's endpoints name their relays as a reader keeps them: PeerIds only, not the endpoint itself, no repeats, at
// most four; a row from before the field names none.
TEST(NodeClaimsTest, DirectoryRowsNameTheirRelaysAsAReaderKeepsThem) {
  const std::string me = "Qm" + std::string(44, 'M');
  const auto peer = [](const char letter) { return "Qm" + std::string(44, letter); };
  const std::string json = R"({"nodes": [
    {"account_id": "account:new", "endpoints": [{"peer_id": ")" +
                           me + R"(", "multiaddrs": [], "relays": [")" + peer('A') + R"(", "junk", ")" + me +
                           R"(", ")" + peer('A') + R"(", ")" + peer('B') + R"(", ")" + peer('C') + R"(", ")" +
                           peer('D') + R"(", ")" + peer('E') + R"("]}]},
    {"account_id": "account:old", "endpoints": [{"peer_id": "QmOld", "multiaddrs": ["/ip4/1.2.3.4/tcp/1"]}]}
  ]})";
  auto hits = MeshNodeHitsFromDirectoryJson(json);
  ASSERT_TRUE(hits) << hits.error().message;
  ASSERT_EQ(hits->size(), 2u);
  ASSERT_EQ((*hits)[0].endpoints.size(), 1u);
  EXPECT_EQ((*hits)[0].endpoints[0].relays, (std::vector<std::string>{peer('A'), peer('B'), peer('C'), peer('D')}));
  ASSERT_EQ((*hits)[1].endpoints.size(), 1u);
  EXPECT_TRUE((*hits)[1].endpoints[0].relays.empty());
  EXPECT_EQ((*hits)[1].endpoints[0].multiaddrs, std::vector<std::string>{"/ip4/1.2.3.4/tcp/1"});
}

} // namespace
} // namespace pp::core
