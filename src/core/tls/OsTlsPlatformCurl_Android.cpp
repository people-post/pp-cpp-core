#if defined(__ANDROID__)

#include "core/tls/internal/OsTlsPlatformCurl.h"

#include "core/tls/internal/OsTlsCaPath.h"

#include <curl/curl.h>

namespace pp::core::os {

void ApplyPlatformCurlSsl(CURL* curl) {
  if (!curl) {
    return;
  }
  // BoringSSL has no built-in trust store. Android ships hashed PEM CAs for
  // OpenSSL-style CAPATH — that directory *is* the platform trust store and
  // tracks OS CA updates (see OsTlsCaPath_Android.cpp).
  if (const char* ca_path = TlsCaPath()) {
    curl_easy_setopt(curl, CURLOPT_CAPATH, ca_path);
  }
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
}

} // namespace pp::core::os

#endif // __ANDROID__
