#include "core/people/DevicePeerId.h"

#include "crypto/PeerId.h"
#include "core/crypto/CryptoUtil.h"

namespace pp::core {

Roe<std::string> DevicePeerIdFromKey(const std::string& device_public_key_b64) {
  auto key = Base64Decode(device_public_key_b64);
  if (!key) {
    return key.error();
  }
  return pp::crypto::PeerIdFromMlDsaPublicKey(*key);
}

} // namespace pp::core
