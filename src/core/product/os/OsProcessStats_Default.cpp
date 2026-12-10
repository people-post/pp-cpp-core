#include "core/product/os/OsProcessStats.h"

#include "core/types/CommonNames.h"

namespace pp::core {

OsProcessStats ReadOsProcessStats() {
  return {}; // no backend yet (the serving node runs on Linux)
}

} // namespace pp::core
