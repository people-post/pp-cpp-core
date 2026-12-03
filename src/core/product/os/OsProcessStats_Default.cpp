#include "core/product/os/OsProcessStats.h"

#include "core/types/CommonNames.h"

namespace pp::core {

OsProcessStats ReadOsProcessStats() {
  return {}; // no backend yet (pp-node runs on Linux)
}

} // namespace pp::core
