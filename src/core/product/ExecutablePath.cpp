#include "core/product/internal/ExecutablePath.h"

#include "core/product/internal/os/OsExecutablePath.h"

namespace pp::core {

std::filesystem::path ExecutablePath() {
  return os::ExecutablePathImpl();
}

} // namespace pp::core
