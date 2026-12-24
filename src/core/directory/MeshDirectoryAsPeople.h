#pragma once

/**
 * A mesh::IDirectoryClient seen as an IPeopleDirectory: what the readers' deprecated constructors hand themselves.
 * Goes with those constructors at pp-cpp-core's next major.
 */

#include "core/directory/IPeopleDirectory.h"

#include "mesh/types/IDirectoryClient.h"

#include <concepts>

namespace pp::core {

/** A client the readers' deprecated constructors take: a mesh directory client that is not already a people one. */
template <typename Client>
concept MeshOnlyDirectoryClient =
    std::derived_from<Client, mesh::IDirectoryClient> && !std::derived_from<Client, IPeopleDirectory>;

class MeshDirectoryAsPeople final : public IPeopleDirectory {
public:
  explicit MeshDirectoryAsPeople(mesh::IDirectoryClient& client) : client_(client) {}

  Roe<std::vector<DirectoryHit>> SearchPeople(const std::string& query) override { return client_.SearchPeople(query); }
  Roe<DirectoryHit> LookupByAccount(const std::string& account_id) override {
    return client_.LookupByAccount(account_id);
  }

private:
  mesh::IDirectoryClient& client_;
};

} // namespace pp::core
