#include "core/net/SwitchableDirectoryClient.h"

#include <gtest/gtest.h>

#include <memory>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

class NamedDirectory : public IDirectoryBackend {
public:
  explicit NamedDirectory(std::string name) : name_(std::move(name)) {}
  Roe<std::vector<DirectoryHit>> SearchPeople(const std::string&) override { return std::vector<DirectoryHit>{Hit()}; }
  Roe<DirectoryHit> LookupByAccount(const std::string&) override { return Hit(); }

private:
  DirectoryHit Hit() const {
    DirectoryHit hit;
    hit.hit_id = name_;
    return hit;
  }
  std::string name_;
};

TEST(SwitchableDirectoryClientTest, WithNoBackendEveryLookupSaysNotConfigured) {
  SwitchableDirectoryClient directory;
  EXPECT_FALSE(directory.Configured());
  EXPECT_FALSE(directory.SearchPeople("alice"));
  EXPECT_FALSE(directory.LookupByAccount("account:a"));
  EXPECT_FALSE(directory.ListMeshNodes());
}

TEST(SwitchableDirectoryClientTest, AHolderFollowsTheConfiguredBackendAcrossChanges) {
  SwitchableDirectoryClient directory;
  IPeopleDirectory& held = directory; // what a resolver keeps

  directory.SetBackend(std::make_shared<NamedDirectory>("first"));
  EXPECT_TRUE(directory.Configured());
  EXPECT_EQ(held.LookupByAccount("account:a")->hit_id, "first");

  directory.SetBackend(std::make_shared<NamedDirectory>("second"));
  EXPECT_EQ(held.LookupByAccount("account:a")->hit_id, "second");

  directory.SetBackend(nullptr);
  EXPECT_FALSE(held.LookupByAccount("account:a"));
}

} // namespace
} // namespace pp::core
