#include "core/tls/CurlSsl.h"

#include "core/tls/internal/OsTlsPlatformCurl.h"

#include <atomic>

#if defined(PP_DEV_CA_BUNDLE)
#include "core/base/RenamedEnv.h"

#include <string>
#endif

namespace pp::core {

namespace {

#if defined(PP_DEV_CA_BUNDLE)
/**
 * Lab and development only (`PP_CA_BUNDLE`, formerly `PP_BROWSER_CA_BUNDLE`): a PEM bundle that replaces curl's CA bundle in Debug desktop
 * builds, so the app lab's TLS relays (signed by a lab CA) are trusted. Read once; unset: curl's own.
 */
const std::string& CaBundleOverride() {
  static const std::string path = [] {
    const char* value = ReadRenamedEnv("PP_CA_BUNDLE", "PP_BROWSER_CA_BUNDLE");
    return std::string(value != nullptr ? value : "");
  }();
  return path;
}
#endif

std::atomic<bool> g_ignore_env_proxy_for_test{false};

} // namespace

void SetCurlIgnoreEnvProxyForTest(const bool ignore) {
  g_ignore_env_proxy_for_test.store(ignore);
}

bool DevCaBundleActive() {
#if defined(PP_DEV_CA_BUNDLE)
  return !CaBundleOverride().empty();
#else
  return false;
#endif
}

void ApplyCurlSslDefaults(CURL* curl) {
  if (!curl) {
    return;
  }
  os::ApplyPlatformCurlSsl(curl);
  if (g_ignore_env_proxy_for_test.load()) {
    curl_easy_setopt(curl, CURLOPT_PROXY, "");
    curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
  }
#if defined(PP_DEV_CA_BUNDLE)
  if (const std::string& bundle = CaBundleOverride(); !bundle.empty()) {
    curl_easy_setopt(curl, CURLOPT_CAINFO, bundle.c_str());
  }
#endif
}

} // namespace pp::core
