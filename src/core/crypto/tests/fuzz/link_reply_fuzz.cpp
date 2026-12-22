// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): the reply a new device gets, through a relay, to the
// link offer it showed (OpenLinkReply). The offer and its one-time keys are the pp-specs link_handshake vectors', so a
// seed made from their replies opens. The input is the reply.

#include "core/crypto/HybridKem.h"
#include "core/crypto/LinkHandshake.h"

#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <span>

namespace {

// pp-specs vectors/link_handshake_vectors.json: kem_coins_hex (64 bytes of 0x61), before every reply's expiry.
constexpr int64_t kNowMs = 1700000000000;

struct Offer {
  pp::core::ByteVector bytes;
  pp::core::LinkOfferKeys keys;
};

const Offer& TheOffer() {
  static const Offer offer = [] {
    const pp::core::ByteVector coins(64, 0x61);
    auto pair = pp::core::HybridKem::GenerateKeyPairFromSeed(coins).value();
    Offer made;
    made.bytes = pp::core::LinkOfferBytes(pair.public_key).value();
    made.keys = pp::core::LinkOfferKeys(std::move(pair.public_key), std::move(pair.private_key));
    return made;
  }();
  return offer;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  const Offer& offer = TheOffer();
  (void)pp::core::OpenLinkReply(offer.bytes, offer.keys, std::span<const uint8_t>(data, size), kNowMs);
  return 0;
}
