#pragma once

#include <algorithm>
#include <cstdint>
#include <limits>
#include <optional>
#include <string_view>

namespace pp::core {

/**
 * Typed reads of a host's environment (a service process's settings): each reads one variable, checks it, and keeps
 * what the host had when the value is not what the variable takes. Which names a host reads, and where they go, are
 * the host's own.
 */

/** The value of `name`, or nullptr when it is unset or empty. */
const char* EnvOrNull(const char* name);

/** An on/off value: true/1/yes/on or false/0/no/off (any case, spaces around ignored); nothing for anything else. */
std::optional<bool> ParseBoolEnv(std::string_view value);

/** What a limit may be: positive, or zero too where 0 turns it off. */
enum class LimitRange { Positive, NonNegative };

/** `value` as a whole number in [0 or 1, max]; nothing otherwise (not a number, trailing text, negative, too big). */
std::optional<int64_t> ParseLimit(const char* value, LimitRange range, int64_t max);

namespace detail {
/**
 * Warns, on the "Config" logger, that `name`=`value` is not a positive (or non-negative) whole number: ignored. Here
 * only for the templates below; not an API.
 */
void WarnNotAWholeNumber(const char* name, const char* value, LimitRange range);
} // namespace detail

/**
 * Deprecated: not an API (the templates below use detail::WarnNotAWholeNumber); removed at a later major (kept in
 * v8.0.0). Same as detail::WarnNotAWholeNumber.
 */
void WarnNotAWholeNumber(const char* name, const char* value, LimitRange range);

/** A count from `name` into `out`; a bad value keeps `out`, with a warning. */
template <typename Count>
void ApplyLimitCountEnv(const char* name, const LimitRange range, std::optional<Count>& out) {
  const char* value = EnvOrNull(name);
  if (value == nullptr) {
    return;
  }
  const auto max = static_cast<int64_t>(std::min<uint64_t>(std::numeric_limits<Count>::max(),
                                                           static_cast<uint64_t>(std::numeric_limits<int64_t>::max())));
  if (const auto parsed = ParseLimit(value, range, max)) {
    out = static_cast<Count>(*parsed);
  } else {
    detail::WarnNotAWholeNumber(name, value, range);
  }
}

/** A duration in `Duration`'s unit (0 or more) from `name` into `out`; a bad value keeps `out`, with a warning. */
template <typename Duration>
void ApplyLimitDurationEnv(const char* name, std::optional<Duration>& out) {
  const char* value = EnvOrNull(name);
  if (value == nullptr) {
    return;
  }
  if (const auto parsed = ParseLimit(value, LimitRange::NonNegative, std::numeric_limits<int64_t>::max())) {
    out = Duration(*parsed);
  } else {
    detail::WarnNotAWholeNumber(name, value, LimitRange::NonNegative);
  }
}

/**
 * A count read under the name it had before (`old_name`), for setups not yet renamed: its value when `name` is unset
 * and it is a whole number in `range`. Every read of a set old name warns on the "Config" logger: ignored while `name`
 * is set, read as `name` otherwise, or ignored when not such a number. Nothing when it is unset (or ignored).
 */
std::optional<int64_t> ReadOldNameCountEnv(const char* old_name, const char* name, LimitRange range);

} // namespace pp::core
