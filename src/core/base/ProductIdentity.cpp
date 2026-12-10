#include "core/base/ProductIdentity.h"

#include <utility>

namespace pp::core {

namespace {

ProductIdentity& Stored() {
  static ProductIdentity identity;
  return identity;
}

void KeepDefaultWhenEmpty(std::string& value, const std::string& fallback) {
  if (value.empty()) {
    value = fallback;
  }
}

} // namespace

void SetProductIdentity(ProductIdentity identity) {
  const ProductIdentity defaults;
  KeepDefaultWhenEmpty(identity.dir_name, defaults.dir_name);
  KeepDefaultWhenEmpty(identity.log_file_name, defaults.log_file_name);
  KeepDefaultWhenEmpty(identity.log_tag, defaults.log_tag);
  KeepDefaultWhenEmpty(identity.crash_dump_title, defaults.crash_dump_title);
  Stored() = std::move(identity);
}

const ProductIdentity& CurrentProductIdentity() {
  return Stored();
}

void ResetProductIdentityForTest() {
  Stored() = ProductIdentity{};
}

} // namespace pp::core
