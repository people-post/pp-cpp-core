#pragma once

#include "core/base/Secret.h"

#include "common/Error.h"

#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/** Resolve profile PIN from CLI flag, then the PP_PIN env (formerly PP_BROWSER_PIN, still read with a warning). */
class PinResolver {
public:
  static Roe<SecretText> Resolve(std::string_view cli_pin);
  static Roe<SecretText> Require(std::string_view cli_pin);
};

} // namespace pp::core
