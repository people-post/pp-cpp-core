#pragma once

/**
 * A directory backend as the client's own code holds one: it answers the people (IPeopleDirectory) and lists the
 * mesh's nodes (pp-cpp-mesh-types' IDirectoryClient). The HTTP client is one; the failover and switchable clients take
 * backends of this kind and are one too. A reader of people takes only the IPeopleDirectory, and the mesh only the
 * node list.
 */

#include "core/directory/IPeopleDirectory.h"

#include "mesh/types/IDirectoryClient.h"

namespace pp::core {

class IDirectoryBackend : public mesh::IDirectoryClient, public IPeopleDirectory {
public:
  ~IDirectoryBackend() override = default;
};

} // namespace pp::core
