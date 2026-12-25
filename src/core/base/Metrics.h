#pragma once

#include "common/Metrics.h"
#include "core/base/ShareableLine.h"

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Deprecated: the "Metrics" channel moved to pp-cpp-common (`common/Metrics.h`, namespace `pp::logging`) and is the
 * same; these names go at a later core major (kept in v8.0.0). Its file, `metrics.log`, is part of the diagnostics a
 * user can send.
 */
using logging::MetricsLine;
using logging::MetricsLog;

} // namespace pp::core
