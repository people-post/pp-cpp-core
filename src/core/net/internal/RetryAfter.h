#pragma once

#include <cstdint>
#include <string>

namespace pp::core {

/** The longest wait a relay's or node's `retry_after_s` is taken at: one day. */
inline constexpr int64_t kMaxRetryAfterS = 24LL * 60 * 60;

/**
 * The `retry_after_s` in a relay's or node's answer body, in seconds: 0 when there is none or it is not above 0, at
 * most kMaxRetryAfterS.
 */
int64_t RetryAfterSeconds(const std::string& body);

} // namespace pp::core
