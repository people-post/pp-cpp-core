// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a picture a contact sends, as the app reads its size
// and orientation (ReadImageHeaderBytes) and drops a JPEG's location before sharing one (StripJpegLocation). The input
// is the file's head. What is stripped reads the same size and strips to itself.

#include "core/base/ImageMetadata.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::vector<uint8_t> bytes(data, data + size);
  const auto header = ReadImageHeaderBytes(bytes);
  if (const auto stripped = StripJpegLocation(bytes)) {
    const auto again = StripJpegLocation(*stripped);
    if (!again || *again != *stripped) {
      std::abort();
    }
    const auto stripped_header = ReadImageHeaderBytes(*stripped);
    if (header.has_value() != stripped_header.has_value() ||
        (header && (header->width != stripped_header->width || header->height != stripped_header->height))) {
      std::abort();
    }
  }
  return 0;
}
