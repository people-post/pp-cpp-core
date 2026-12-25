#pragma once

#include "common/Diag.h"
#include "core/base/ShareableLine.h"

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Deprecated: the "Diag" channel moved to pp-cpp-common (`common/Diag.h`, namespace `pp::logging`) and is the same;
 * these names go at a later core major (kept in v8.0.0). Its file is `logs/diag.log`; it goes with the developer log
 * (ProductIdentity::log_file_name) only when the user sends their run logs.
 */
using logging::DiagLine;
using logging::DiagLog;

} // namespace pp::core
