#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"

#include "crypto/MlDsa.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

using ::pp::crypto::kMlDsa65PublicKeyBytes;
using ::pp::crypto::kMlDsa65SecretKeyBytes;
using ::pp::crypto::kMlDsa65SignatureBytes;
using ::pp::crypto::MlDsa;
using ::pp::crypto::MlDsaKeyPair;

/** Account ID: account:<base64url-unpadded(BLAKE2b-256(ML-DSA-65 pk))>. */
Roe<std::string> AccountIdFromMlDsaPublicKey(const ByteVector& public_key);

} // namespace pp::core
