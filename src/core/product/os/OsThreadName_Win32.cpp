#if defined(_WIN32)

#include "core/product/os/OsThreadName.h"

#include <windows.h>

#include <string>

namespace pp::core::os {

void SetCurrentThreadName(const std::string& name) {
  const std::wstring wide(name.begin(), name.end());
  (void)SetThreadDescription(GetCurrentThread(), wide.c_str());
}

} // namespace pp::core::os

#endif
