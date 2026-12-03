#pragma once

#include "core/base/Secret.h"

#include "common/Error.h"

#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/** Resolve profile PIN from CLI flag, then PP_BROWSER_PIN env. */
class PinResolver {
public:
  static Roe<SecretText> Resolve(std::string_view cli_pin);
  static Roe<SecretText> Require(std::string_view cli_pin);
};

} // namespace pp::core
