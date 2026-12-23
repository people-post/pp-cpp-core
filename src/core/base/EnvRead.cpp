#include "core/base/EnvRead.h"

#include "common/Logger.h"

#include <cctype>
#include <cstdlib>
#include <string>

namespace pp::core {
namespace {

std::string TrimSpaces(std::string_view in) {
  size_t begin = 0;
  while (begin < in.size() && std::isspace(static_cast<unsigned char>(in[begin]))) {
    ++begin;
  }
  size_t end = in.size();
  while (end > begin && std::isspace(static_cast<unsigned char>(in[end - 1]))) {
    --end;
  }
  return std::string(in.substr(begin, end - begin));
}

const char* RangeWord(const LimitRange range) {
  return range == LimitRange::Positive ? "positive" : "non-negative";
}

} // namespace

const char* EnvOrNull(const char* name) {
  const char* v = std::getenv(name);
  if (v == nullptr || v[0] == '\0') {
    return nullptr;
  }
  return v;
}

std::optional<bool> ParseBoolEnv(std::string_view value) {
  std::string v = TrimSpaces(value);
  for (char& c : v) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  if (v.empty()) {
    return std::nullopt;
  }
  if (v == "1" || v == "true" || v == "yes" || v == "on") {
    return true;
  }
  if (v == "0" || v == "false" || v == "no" || v == "off") {
    return false;
  }
  return std::nullopt;
}

std::optional<int64_t> ParseLimit(const char* value, const LimitRange range, const int64_t max) {
  try {
    size_t used = 0;
    const long long parsed = std::stoll(value, &used);
    const int64_t min = range == LimitRange::Positive ? 1 : 0;
    if (used != std::string(value).size() || parsed < min || parsed > max) {
      return std::nullopt;
    }
    return static_cast<int64_t>(parsed);
  } catch (...) {
    return std::nullopt;
  }
}

void detail::WarnNotAWholeNumber(const char* name, const char* value, const LimitRange range) {
  logging::getLogger("Config").warning << name << "=" << value << " is not a " << RangeWord(range)
                                       << " whole number: ignored";
}

void WarnNotAWholeNumber(const char* name, const char* value, const LimitRange range) {
  detail::WarnNotAWholeNumber(name, value, range);
}

std::optional<int64_t> ReadOldNameCountEnv(const char* old_name, const char* name, const LimitRange range) {
  const char* old_value = EnvOrNull(old_name);
  if (old_value == nullptr) {
    return std::nullopt;
  }
  auto log = logging::getLogger("Config");
  if (EnvOrNull(name) != nullptr) {
    log.warning << old_name << " is ignored: " << name << " is set; remove the old name";
    return std::nullopt;
  }
  if (const auto count = ParseLimit(old_value, range, std::numeric_limits<int64_t>::max())) {
    log.warning << old_name << " is deprecated: read as " << name << "=" << *count << "; rename it";
    return count;
  }
  log.warning << old_name << "=" << old_value << " is deprecated and not a " << RangeWord(range)
              << " whole number: ignored (use " << name << ")";
  return std::nullopt;
}

} // namespace pp::core
