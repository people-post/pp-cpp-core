#pragma once

#include "core/error/AppError.h"

namespace pp::core {

/**
 * Map a libcurl result code (CURLcode, passed as int so callers need no curl header here) to the
 * network error code that names its cause: DNS, connect, timeout, TLS (certificate / verification failures only). Anything else is Unreachable.
 */
Err::Network NetworkCodeFromCurl(int curl_code);

} // namespace pp::core
