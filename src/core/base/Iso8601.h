#pragma once

#include <cstdint>
#include <optional>
#include <string>

namespace pp::core {

/**
 * The relay's times in ISO-8601 UTC, as JavaScript's `Date.toISOString()` writes them
 * (`2026-07-13T12:00:00.123Z`), so the two compare as strings. Empty for a negative time.
 */
std::string FormatIso8601UnixMs(int64_t unix_ms);

/**
 * `YYYY-MM-DDTHH:MM:SS`, optionally `.f` to `.fff` (more digits are ignored), read as UTC; what follows the seconds
 * and their fraction is not checked. None when malformed.
 */
std::optional<int64_t> ParseIso8601UnixMs(const std::string& iso);

} // namespace pp::core
