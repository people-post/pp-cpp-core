#if !defined(__ANDROID__)

#include "core/tls/internal/OsTlsCaPath.h"

namespace pp::core::os {

const char* TlsCaPath() {
  return nullptr;
}

} // namespace pp::core::os

#endif
