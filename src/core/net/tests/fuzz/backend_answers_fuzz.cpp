// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the org backend's answers as the app reads them: the
// client compatibility document (ParseClientCompatDocument, ParseSemverCore), the directory's mesh nodes and rows
// (MeshNodeHitsFromDirectoryJson, DirectoryHitFromJson, ReadDirectoryRowKeys), and a tool result shown as people
// blocks (TryPeopleDiscoveryBlocksFromToolJson). The input is the answer's body.

#include "core/net/ClientCompat.h"
#include "core/net/OrgBackendClients.h"
#include "core/people/types/DirectoryJson.h"
#include "core/people/types/PeopleDiscoveryBlocks.h"

#include "common/ValueJson.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string body(reinterpret_cast<const char*>(data), size);

  (void)ParseClientCompatDocument(body);
  (void)ParseSemverCore(body);
  (void)MeshNodeHitsFromDirectoryJson(body);
  if (const auto row = pp::common::TryParseObject(body)) {
    (void)ReadDirectoryRowKeys(*row);
    const auto hit = DirectoryHitFromJson(*row);
    (void)DirectoryHitFromJson(DirectoryHitToJson(hit));
  }
  (void)TryPeopleDiscoveryBlocksFromToolJson(body);
  return 0;
}
