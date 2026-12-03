#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif

#if !defined(__ANDROID__) && !(defined(__APPLE__) && TARGET_OS_IPHONE)

#include "core/tls/internal/OsTlsPlatformCurl.h"

namespace pp::core::os {

void ApplyPlatformCurlSsl(CURL* /*curl*/) {
  // Desktop: curl uses Secure Transport (macOS), Schannel (Windows), or a
  // host CA bundle (Linux) — no extra setup required.
}

} // namespace pp::core::os

#endif
