// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a file an operator shares: any shared file's
// envelope (ReadSharedFile, which refuses a secret anywhere in it) and a finished certificate (ReadCertificateFile).
// The input is the file's text. A certificate file that reads writes back (CertificateFileJson) to text that reads the
// same.

#include "core/people/card/SharedFile.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string_view text(reinterpret_cast<const char*>(data), size);

  (void)ReadSharedFile(text, 128 * 1024);
  if (const auto file = ReadCertificateFile(text)) {
    const auto again = ReadCertificateFile(CertificateFileJson(*file));
    if (!again || *again != *file) {
      std::abort();
    }
  }
  return 0;
}
