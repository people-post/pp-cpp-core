#pragma once

#include "common/Logger.h"
#include "core/types/CommonNames.h"

namespace pp::core {

logging::Level DefaultRootLogLevel(bool debug_mode);

/** Process-wide emit floor for Install at startup (see logging::setEmitFloor).
 *  Android release: WARNING so INFO call sites survive `adb logcat -s <tag>:W` (ProductIdentity::log_tag).
 *  Elsewhere / debug: DEBUG (no boost). */
logging::Level DefaultEmitFloor(bool debug_mode);

} // namespace pp::core
