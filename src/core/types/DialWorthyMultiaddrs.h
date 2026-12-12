#pragma once

// DialWorthyMultiaddrs moved to pp-cpp-mesh-types (mesh/types/DialWorthyMultiaddrs.h, pp::mesh; pp-specs
// mesh-node-boundary MB002). This header forwards it for one release, for code that still includes it here; include
// the mesh-types header and call pp::mesh::DialWorthyMultiaddrs instead. It goes in the next release.

#include "mesh/types/DialWorthyMultiaddrs.h"

namespace pp::core {

using pp::mesh::DialWorthyMultiaddrs;

} // namespace pp::core
