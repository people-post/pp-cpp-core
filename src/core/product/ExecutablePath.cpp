#include "core/product/ExecutablePath.h"

#include "core/product/os/OsExecutablePath.h"

namespace pp::core {

std::filesystem::path ExecutablePath() {
  return os::ExecutablePathImpl();
}

} // namespace pp::core
