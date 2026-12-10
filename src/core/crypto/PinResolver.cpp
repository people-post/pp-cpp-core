#include "core/crypto/PinResolver.h"

#include "core/base/RenamedEnv.h"
#include "core/error/AppError.h"

#include "core/types/CommonNames.h"

namespace pp::core {

Roe<SecretText> PinResolver::Resolve(std::string_view cli_pin) {
  if (!cli_pin.empty()) {
    return SecretText(cli_pin);
  }
  if (const char* env = ReadRenamedEnv("PP_PIN", "PP_BROWSER_PIN")) {
    return SecretText(env);
  }
  return AppError::Pin(Err::Pin::Required, "No PIN provided");
}

Roe<SecretText> PinResolver::Require(std::string_view cli_pin) {
  auto resolved = Resolve(cli_pin);
  if (!resolved) {
    return AppError::Pin(Err::Pin::Required, "Profile PIN required via --pin, PP_PIN, or in-app unlock");
  }
  return resolved;
}

} // namespace pp::core
