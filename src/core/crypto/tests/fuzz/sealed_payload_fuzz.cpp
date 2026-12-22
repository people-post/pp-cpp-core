// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a sealed payload's framing as a contact's message
// carries it (EncryptedPayload::DecodeBlob, DecodeBase64). The input is the blob; also read as base64 text. A blob that
// decodes encodes back to the same bytes.

#include "core/crypto/EncryptedPayload.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using pp::core::EncryptedPayload;
  const pp::core::ByteVector bytes(data, data + size);
  if (const auto blob = EncryptedPayload::DecodeBlob(bytes)) {
    const auto encoded = EncryptedPayload::EncodeBlob(blob.value());
    if (!encoded || encoded.value() != bytes) {
      std::abort();
    }
  }
  (void)EncryptedPayload::DecodeBase64(std::string(reinterpret_cast<const char*>(data), size));
  return 0;
}
