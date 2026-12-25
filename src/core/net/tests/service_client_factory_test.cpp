#include "core/net/internal/OrgBackendClientFactory.h"
#include "core/net/testing/MockOrgBackendClients.h"

#include <gtest/gtest.h>

#include <memory>

namespace {

/** The endpoints a config names (relay, directory, registration). */
struct Endpoints {
  pp::core::ServiceEndpointConfig relay;
  pp::core::DirectoryConfig directory;
  pp::core::ServiceEndpointConfig registration;
};

} // namespace

TEST(OrgBackendClientFactoryTest, BuildsHttpClientsWhenConfigured) {
  Endpoints config;
  config.relay.base_url = "https://relay.example";
  config.directory.base_url = "https://directory.example";
  config.registration.base_url = "https://registration.example";

  auto clients = pp::core::CreateOrgBackendClients(config.relay, config.directory, config.registration);
  ASSERT_TRUE(static_cast<bool>(clients.directory));
  ASSERT_TRUE(static_cast<bool>(clients.registration));
  ASSERT_TRUE(static_cast<bool>(clients.blob));
  ASSERT_TRUE(static_cast<bool>(clients.client_compat));
}

TEST(OrgBackendClientFactoryTest, LeavesClientsUnsetWhenBaseUrlEmpty) {
  Endpoints empty_config;
  auto empty_clients =
      pp::core::CreateOrgBackendClients(empty_config.relay, empty_config.directory, empty_config.registration);
  EXPECT_FALSE(static_cast<bool>(empty_clients.directory));
  EXPECT_FALSE(static_cast<bool>(empty_clients.registration));
  EXPECT_FALSE(static_cast<bool>(empty_clients.blob));
  EXPECT_FALSE(static_cast<bool>(empty_clients.client_compat));
}

TEST(OrgBackendClientFactoryTest, BuildsFailoverDirectoryFromProviders) {
  Endpoints config;
  config.directory.providers = {{"https://dir-a.example", "http"}, {"https://dir-b.example", "http"}};
  auto clients = pp::core::CreateOrgBackendClients(config.relay, config.directory, config.registration);
  ASSERT_TRUE(static_cast<bool>(clients.directory));
  // Failover client is opaque; a call fails against unreachable hosts but must route through the wrapper.
  const auto nodes = clients.directory->ListMeshNodes();
  EXPECT_FALSE(static_cast<bool>(nodes));
}

TEST(OrgBackendClientFactoryTest, SkipsNonHttpDirectoryProviders) {
  Endpoints config;
  config.directory.providers = {{"https://dir-a.example", "amp"}, {"https://dir-b.example", "http"}};
  auto clients = pp::core::CreateOrgBackendClients(config.relay, config.directory, config.registration);
  ASSERT_TRUE(static_cast<bool>(clients.directory));
}

namespace {

class ScriptedDirectoryClient : public pp::core::IDirectoryBackend {
public:
  explicit ScriptedDirectoryClient(bool fail) : fail_(fail) {}

  pp::core::Roe<std::vector<pp::core::DirectoryHit>> SearchPeople(const std::string& /*query*/) override {
    if (fail_) {
      return pp::core::Error("scripted search fail");
    }
    return std::vector<pp::core::DirectoryHit>{};
  }
  pp::core::Roe<pp::core::DirectoryHit> LookupByAccount(const std::string& /*account_id*/) override {
    return pp::core::Error("unused");
  }
  pp::core::Roe<std::vector<pp::mesh::MeshNodeHit>> ListMeshNodes() override {
    ++list_calls;
    if (fail_) {
      return pp::core::Error("scripted list fail");
    }
    pp::mesh::MeshNodeHit hit;
    hit.account_id = "account:ok";
    return std::vector<pp::mesh::MeshNodeHit>{hit};
  }

  int list_calls = 0;

private:
  bool fail_ = false;
};

} // namespace

TEST(OrgBackendClientFactoryTest, FailoverDirectoryClientUsesSecondBackend) {
  std::vector<std::unique_ptr<pp::core::IDirectoryBackend>> backends;
  auto first = std::make_unique<ScriptedDirectoryClient>(true);
  auto second = std::make_unique<ScriptedDirectoryClient>(false);
  auto* second_ptr = second.get();
  backends.push_back(std::move(first));
  backends.push_back(std::move(second));
  pp::core::FailoverDirectoryClient failover(std::move(backends));
  auto nodes = failover.ListMeshNodes();
  ASSERT_TRUE(static_cast<bool>(nodes));
  ASSERT_EQ(nodes->size(), 1u);
  EXPECT_EQ(nodes->front().account_id, "account:ok");
  EXPECT_EQ(second_ptr->list_calls, 1);
}
