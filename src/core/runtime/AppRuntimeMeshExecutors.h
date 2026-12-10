#pragma once

#include "mesh/types/MeshExecutors.h"

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * AppRuntime's executors for a mesh: `work` on the worker pool's Normal lane, `blocking` on its Background
 * lane, so a long wait never holds up short jobs. Every mesh the product or a serving node starts takes these.
 */
mesh::MeshExecutors AppRuntimeMeshExecutors();

} // namespace pp::core
