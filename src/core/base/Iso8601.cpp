#include "core/base/Iso8601.h"

#include "common/CivilTime.h"
#include "core/types/CommonNames.h"

#include <cctype>
#include <cstdio>
#include <ctime>

namespace pp::core {

std::string FormatIso8601UnixMs(const int64_t unix_ms) {
  std::tm tm{};
  if (unix_ms < 0 || !civil_time::UtcTime(static_cast<time_t>(unix_ms / 1000), &tm)) {
    return {};
  }
  char text[64]; // wide enough for GCC's worst-case %d analysis (-Wformat-truncation)
  std::snprintf(text, sizeof(text), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<int>(unix_ms % 1000));
  return text;
}

std::optional<int64_t> ParseIso8601UnixMs(const std::string& iso) {
  if (iso.size() < 19) {
    return std::nullopt;
  }
  int year = 0;
  int month = 0;
  int day = 0;
  int hour = 0;
  int minute = 0;
  int second = 0;
  if (std::sscanf(iso.c_str(), "%d-%d-%dT%d:%d:%d", &year, &month, &day, &hour, &minute, &second) != 6) {
    return std::nullopt;
  }
  std::tm tm{};
  tm.tm_year = year - 1900;
  tm.tm_mon = month - 1;
  tm.tm_mday = day;
  tm.tm_hour = hour;
  tm.tm_min = minute;
  tm.tm_sec = second;
  tm.tm_isdst = 0;
  const time_t seconds = civil_time::TimeGm(&tm);
  if (seconds == static_cast<time_t>(-1)) {
    return std::nullopt;
  }
  int64_t ms = static_cast<int64_t>(seconds) * 1000;
  const size_t dot = iso.find('.');
  if (dot != std::string::npos && dot + 1 < iso.size()) {
    int frac = 0;
    int digits = 0;
    for (size_t i = dot + 1; i < iso.size() && std::isdigit(static_cast<unsigned char>(iso[i])) && digits < 3; ++i) {
      frac = frac * 10 + (iso[i] - '0');
      ++digits;
    }
    while (digits > 0 && digits < 3) {
      frac *= 10;
      ++digits;
    }
    ms += frac;
  }
  return ms;
}

} // namespace pp::core
