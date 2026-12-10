#pragma once

#include <cstdlib>
#include <optional>
#include <string>

namespace pp::core::test {

/**
 * Sets an environment variable for one scope and puts back what it was. nullptr unsets it (e.g. clear HOME so Windows
 * tilde expansion falls back to USERPROFILE); on Windows an empty value unsets it too.
 */
class ScopedEnv {
public:
  ScopedEnv(const char* name, const char* value) : name_(name) {
    if (const char* prev = std::getenv(name)) {
      previous_ = prev;
    }
    Apply(value);
  }

  ~ScopedEnv() { Apply(previous_ ? previous_->c_str() : nullptr); }

  ScopedEnv(const ScopedEnv&) = delete;
  ScopedEnv& operator=(const ScopedEnv&) = delete;

private:
  void Apply(const char* value) {
#if defined(_WIN32)
    assignment_ = value ? (std::string(name_) + "=" + value) : (std::string(name_) + "=");
    _putenv(assignment_.c_str());
#else
    if (value) {
      setenv(name_, value, 1);
    } else {
      unsetenv(name_);
    }
#endif
  }

  const char* name_;
  std::optional<std::string> previous_;
  std::string assignment_;
};

} // namespace pp::core::test
