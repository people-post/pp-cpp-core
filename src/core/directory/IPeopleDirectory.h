#pragma once

#include "core/directory/DirectoryWords.h"

#include "common/Error.h"

#include <string>
#include <vector>

namespace pp::core {

/**
 * The people directory's two calls (pp-specs programs/dependency-graph DG008). A reader of the directory (contacts,
 * people search, a key lookup) is handed one and never sees the client that implements it. Listing the mesh's nodes
 * is not the people directory's.
 */
class IPeopleDirectory {
public:
  virtual ~IPeopleDirectory() = default;

  /** People matching `query` (a name, a nickname, an id). */
  virtual Roe<std::vector<DirectoryHit>> SearchPeople(const std::string& query) = 0;
  /** The person whose Account ID is `account_id`. */
  virtual Roe<DirectoryHit> LookupByAccount(const std::string& account_id) = 0;
};

} // namespace pp::core
