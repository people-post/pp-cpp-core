// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a relay certificate from outside, as a relay's identity
// answer carries it (ReceiveRelayCertificate, version 1 and 2 readers) and an operator's tool reads a body before
// signing (DecodeRelayCertificateBody). The input is the certificate blob; it is checked against the relay id of the
// pp-specs relay_certificate vectors, so a seed made from them reaches the signatures. A body that decodes encodes
// back to the same bytes.

#include "core/net/certificate/RelayCertificate.h"

#include "core/crypto/SignedBytes.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

namespace {

// The vectors' relay and time (pp-specs vectors/relay_certificate_vectors.json: pinned_relay_id, now_ms).
constexpr char kPinnedRelayId[] = "relay:lelZMZgWuhoMQTvLLUT1C5qlJBPX66oxOLzIT_VsEs4";
constexpr int64_t kNowMs = 1793404800000;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  static const pp::core::RelayId pinned = pp::core::RelayId::Parse(kPinnedRelayId).value();
  const std::span<const uint8_t> blob(data, size);

  for (const uint8_t max_version : {pp::core::kRelayCertificateVersion, pp::core::kRelayCertificateVersion2}) {
    const pp::core::RelayCertificateCheck check = pp::core::ReceiveRelayCertificate(blob, pinned, kNowMs, max_version);
    if (check.accepted() && !check.certificate) {
      std::abort();
    }
  }

  // The body inside the blob (`version ‖ LenBytes body ‖ …`), read as the operators' tool reads one.
  pp::core::SignedBlobReader in(blob);
  const uint8_t version = in.U8();
  const pp::core::ByteVector body = in.Bytes();
  if (!in.ok()) {
    return 0;
  }
  const auto decoded = pp::core::DecodeRelayCertificateBody(body, version);
  if (decoded) {
    const pp::core::ByteVector encoded = pp::core::EncodeRelayCertificateBody(decoded.value());
    if (!std::equal(encoded.begin(), encoded.end(), body.begin(), body.end())) {
      std::abort();
    }
  }
  return 0;
}
