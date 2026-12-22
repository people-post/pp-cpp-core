// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a typed blob from outside, as every signed record's
// key, signature and KEM ciphertext is read (ReadTypedBlob, ReadTypedBlobB64). The first byte picks the kind; the rest
// is the blob. What reads writes back to the same bytes.

#include "core/crypto/TypedBlob.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0) {
    return 0;
  }
  const auto kind = static_cast<pp::crypto::BlobKind>(1 + data[0] % 7);
  const std::span<const uint8_t> blob(data + 1, size - 1);

  const pp::core::TypedRead read = pp::core::ReadTypedBlob(kind, blob, "fuzz");
  if (read.ok()) {
    if (read.alg_id == pp::core::WrittenAlgId(kind)) {
      auto written = pp::core::WriteTypedBlob(kind, read.raw);
      if (!written || !std::equal(written.value().begin(), written.value().end(), blob.begin(), blob.end())) {
        std::abort();
      }
    }
  }

  // The same bytes as a JSON field's text: base64 or not, it never crashes.
  const std::string text(reinterpret_cast<const char*>(blob.data()), blob.size());
  (void)pp::core::ReadTypedBlobB64(kind, text, "fuzz");
  return 0;
}
