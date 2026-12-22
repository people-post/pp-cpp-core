// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a relay's answers as the app reads them from any relay
// URL it is given: the identity (`GET /v1/relay-identity`, ParseRelayIdentity, then the certificate it carries as
// RelayPins checks it, ReceiveRelayCertificateB64) and the refusal code in an error body (RelayRefusalCode). The input
// is the answer's body.

#include "core/net/RelayAudience.h"
#include "core/net/RelayIdentity.h"
#include "core/net/certificate/RelayCertificate.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

namespace {

// pp-specs vectors/relay_certificate_vectors.json: now_ms.
constexpr int64_t kNowMs = 1793404800000;

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  const std::string body(reinterpret_cast<const char*>(data), size);

  if (const auto identity = ParseRelayIdentity(body)) {
    if (identity.value().relay_id.empty() || identity.value().certificate_b64.empty()) {
      std::abort(); // taken only with both
    }
    (void)ReceiveRelayCertificateB64(identity.value().certificate_b64, identity.value().relay_id, kNowMs,
                                     kRelayCertificateVersion2);
  }
  (void)RelayRefusalCode(body);
  return 0;
}
