// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the recovery phrase the user types
// (DecodeRecoveryPhrase). The input is the phrase. A seed that decodes encodes (EncodeRecoveryPhrase) to a phrase that
// decodes to the same seed.

#include "core/crypto/RecoveryPhrase.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const auto seed = DecodeRecoveryPhrase(std::string_view(reinterpret_cast<const char*>(data), size));
  if (seed) {
    const auto phrase = EncodeRecoveryPhrase(*seed);
    const auto again = phrase ? DecodeRecoveryPhrase(*phrase) : seed;
    if (!phrase || !again || *again != *seed) {
      std::abort();
    }
  }
  return 0;
}
