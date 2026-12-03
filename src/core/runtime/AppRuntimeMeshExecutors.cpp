#include "core/runtime/AppRuntimeMeshExecutors.h"

#include "common/runtime/AppRuntime.h"
#include "core/types/CommonNames.h"

namespace pp::core {

mesh::MeshExecutors AppRuntimeMeshExecutors() {
  mesh::MeshExecutors executors;
  executors.work = AppRuntime::WorkerExecutor(WorkerLane::Normal);
  executors.blocking = AppRuntime::WorkerExecutor(WorkerLane::Background);
  return executors;
}

} // namespace pp::core
