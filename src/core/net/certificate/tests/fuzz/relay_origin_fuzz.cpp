// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a relay the user types or pastes: a bare relay origin
// (ParseRelayOrigin) and a relay link with its relay id (ParseRelayLink), with and without developer builds' http. The
// input's first byte chooses http (odd: allowed); the rest is the text. A base URL that is taken parses as itself, and
// a link written from what was taken (RelayLink) parses as the same relay.

#include "core/net/certificate/RelayOrigins.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  if (size == 0) {
    return 0;
  }
  const bool allow_http = (data[0] & 1) != 0;
  const std::string text(reinterpret_cast<const char*>(data + 1), size - 1);

  const ParsedRelayOrigin origin = ParseRelayOrigin(text, allow_http);
  if (origin.problem == RelayOriginProblem::None) {
    const ParsedRelayOrigin again = ParseRelayOrigin(origin.base_url, allow_http);
    if (again.problem != RelayOriginProblem::None || again.base_url != origin.base_url) {
      std::abort();
    }
  }
  const ParsedRelayOrigin link = ParseRelayLink(text, allow_http);
  if (link.problem == RelayOriginProblem::None) {
    const ParsedRelayOrigin again = ParseRelayLink(RelayLink(link.base_url, link.relay_id), allow_http);
    if (again.problem != RelayOriginProblem::None || again.base_url != link.base_url ||
        again.relay_id != link.relay_id) {
      std::abort();
    }
  }
  return 0;
}
