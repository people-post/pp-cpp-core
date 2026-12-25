#pragma once

#include "common/ShareableLine.h"

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Deprecated: the shareable line moved to pp-cpp-common (`common/ShareableLine.h`, namespace `pp::logging`) and is
 * the same type; these names go at a later core major (kept in v8.0.0). Use `pp::logging::ShareWord`, `ShareableLine`,
 * `ShortRandomId` and `ShareableRef` there.
 */
using logging::ShareableLine;
using logging::ShareableRef;
using logging::ShareWord;
using logging::ShortRandomId;

} // namespace pp::core
