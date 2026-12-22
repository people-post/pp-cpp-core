// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): blob ids and chunk proofs from outside, as a store's
// requests and answers carry them (BlobId::Parse, BlobId::FromRaw, ReadBlobProof). The input is lines: the first is
// read as an id, every line as one hash of a proof. What reads writes back to the same text.

#include "core/crypto/blob/BlobId.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>
#include <string>
#include <string_view>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using pp::core::BlobId;
  const std::string_view text(reinterpret_cast<const char*>(data), size);

  std::vector<std::string> lines;
  for (size_t start = 0;;) {
    const size_t end = text.find('\n', start);
    lines.emplace_back(text.substr(start, end == std::string_view::npos ? std::string_view::npos : end - start));
    if (end == std::string_view::npos) {
      break;
    }
    start = end + 1;
  }

  if (const auto id = BlobId::Parse(lines.front())) {
    if (id->empty() || id->ToString() != lines.front()) {
      std::abort();
    }
  }
  if (const auto id = BlobId::FromRaw(std::span<const uint8_t>(data, size))) {
    if (!std::equal(id->raw().begin(), id->raw().end(), data, data + size)) {
      std::abort();
    }
  }
  if (const auto proof = pp::core::ReadBlobProof(lines)) {
    if (pp::core::BlobProofText(*proof) != lines) {
      std::abort();
    }
  }
  return 0;
}
