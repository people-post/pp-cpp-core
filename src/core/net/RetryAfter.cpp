#include "core/net/internal/RetryAfter.h"

#include "common/ValueJson.h"
#include "core/types/CommonNames.h"

#include <algorithm>
#include <optional>

namespace pp::core {

int64_t RetryAfterSeconds(const std::string& body) {
  const std::optional<Object> root = TryParseObject(body);
  const int64_t retry_s = root ? root->getIf<int64_t>("retry_after_s").value_or(0) : 0;
  return retry_s > 0 ? std::min(retry_s, kMaxRetryAfterS) : 0;
}

} // namespace pp::core
