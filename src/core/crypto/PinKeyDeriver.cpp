#include "core/crypto/internal/PinKeyDeriver.h"

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"

#include <sodium.h>
#include "core/types/CommonNames.h"

namespace pp::core {

PinKdfParams PinKeyDeriver::DefaultParams() {
  PinKdfParams params;
  params.opslimit = crypto_pwhash_OPSLIMIT_INTERACTIVE;
  params.memlimit = crypto_pwhash_MEMLIMIT_INTERACTIVE;
  params.salt.assign(crypto_pwhash_SALTBYTES, 0);
  return params;
}

Roe<PinKdfParams> PinKeyDeriver::GenerateParams() {
  EnsureSodiumInit();
  PinKdfParams params = DefaultParams();
  randombytes_buf(params.salt.data(), params.salt.size());
  return params;
}

Roe<pp::crypto::SecretArray<kDataEncryptionKeySize>> PinKeyDeriver::DeriveKek(std::string_view pin,
                                                                              const PinKdfParams& params) {
  if (pin.empty()) {
    return Error("PIN must not be empty");
  }
  if (params.salt.size() != crypto_pwhash_SALTBYTES) {
    return Error("Invalid PIN KDF salt size");
  }
  if (params.opslimit == 0 || params.memlimit == 0) {
    return Error("Invalid PIN KDF limits");
  }
  EnsureSodiumInit();
  auto kek =
      pp::crypto::SecretArray<kDataEncryptionKeySize>::Filled([&](std::span<uint8_t, kDataEncryptionKeySize> out) {
        return crypto_pwhash(out.data(), out.size(), pin.data(), pin.size(), params.salt.data(), params.opslimit,
                             params.memlimit, crypto_pwhash_ALG_ARGON2ID13) == 0;
      });
  if (!kek) {
    return Error("PIN key derivation failed");
  }
  return std::move(*kek);
}

} // namespace pp::core
