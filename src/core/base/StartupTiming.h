#pragma once

#include "common/StartupTiming.h"

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Deprecated: startup timing moved to pp-cpp-common (`common/StartupTiming.h`, namespace `pp::logging`) and is the
 * same; these names go at a later core major (kept in v8.0.0). Grep logs for "[startup]"; the lines show at INFO
 * (--debug or --startup-timing).
 */
using logging::EnableStartupTimingLogs;
using logging::StartupEpoch;
using logging::StartupLog;
using logging::StartupMark;
using logging::StartupPhase;

} // namespace pp::core
