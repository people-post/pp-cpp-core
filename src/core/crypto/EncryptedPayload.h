#pragma once

#include "core/crypto/CryptoTypes.h"
#include "core/crypto/MessageCipher.h"

#include "common/Error.h"

#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

class EncryptedPayload {
public:
  static Roe<ByteVector> EncodeBlob(const EncryptedBlob& blob);
  static Roe<EncryptedBlob> DecodeBlob(const ByteVector& bytes);
  /** The same, taking the bytes: the ciphertext keeps their storage (no second copy of a large blob). */
  static Roe<EncryptedBlob> DecodeBlob(ByteVector&& bytes);
  static std::string EncodeBase64(const ByteVector& blob);
  static Roe<ByteVector> DecodeBase64(const std::string& payload_b64);
};

} // namespace pp::core
