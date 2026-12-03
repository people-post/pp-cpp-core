#include "core/runtime/BackgroundActivity.h"

namespace pp::core {

struct BackgroundActivity::State {};

BackgroundActivity::BackgroundActivity(const std::string& /*name*/) {
  ++Held();
}

BackgroundActivity::~BackgroundActivity() {
  --Held();
}

} // namespace pp::core
