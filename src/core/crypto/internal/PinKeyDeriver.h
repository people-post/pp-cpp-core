#pragma once

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoTypes.h"
#include "crypto/Secret.h"

#include "common/Error.h"

#include <cstddef>
#include <cstdint>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

struct PinKdfParams {
  uint64_t opslimit = 0;
  uint64_t memlimit = 0;
  ByteVector salt;
};

class PinKeyDeriver {
public:
  static PinKdfParams DefaultParams();
  static Roe<PinKdfParams> GenerateParams();
  /** The key that wraps the DEK, from `pin` (Argon2id); held as a secret, wiped when it goes. */
  static Roe<pp::crypto::SecretArray<kDataEncryptionKeySize>> DeriveKek(std::string_view pin,
                                                                        const PinKdfParams& params);
};

} // namespace pp::core
