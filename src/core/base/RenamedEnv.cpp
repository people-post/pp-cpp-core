#include "core/base/RenamedEnv.h"

#include "common/Logger.h"
#include "core/types/CommonNames.h"

#include <cstdlib>
#include <mutex>
#include <set>
#include <string>

namespace pp::core {

namespace {

const char* NonEmptyEnv(const char* name) {
  const char* value = std::getenv(name);
  return (value != nullptr && *value != '\0') ? value : nullptr;
}

/** True the first time `old_name` is passed in this process. */
bool FirstUseOf(const char* old_name) {
  static std::mutex mutex;
  static std::set<std::string> warned;
  const std::lock_guard<std::mutex> lock(mutex);
  return warned.insert(old_name).second;
}

} // namespace

const char* ReadRenamedEnv(const char* name, const char* old_name) {
  if (const char* value = NonEmptyEnv(name)) {
    return value;
  }
  const char* old_value = NonEmptyEnv(old_name);
  if (old_value != nullptr && FirstUseOf(old_name)) {
    logging::getLogger("Env").warning << old_name << " is the old name of " << name << ": set " << name
                                      << " instead (the old name is still read for now)";
  }
  return old_value;
}

} // namespace pp::core
