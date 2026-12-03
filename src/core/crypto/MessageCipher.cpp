#include "core/crypto/MessageCipher.h"

#include "core/crypto/CryptoConstants.h"
#include "core/types/CommonNames.h"

namespace pp::core {

static_assert(kAeadNonceSize == pp::crypto::XChaCha20Poly1305::kNonceBytes);
static_assert(kSessionKeySize == pp::crypto::XChaCha20Poly1305::kKeyBytes);

Roe<ByteVector> MessageCipher::GenerateNonce() {
  return pp::crypto::XChaCha20Poly1305::RandomNonce();
}

Roe<EncryptedBlob> MessageCipher::Encrypt(const ByteVector& session_key, const ByteVector& plaintext,
                                          const ByteVector& aad, const ByteVector& nonce) {
  return pp::crypto::XChaCha20Poly1305::Seal(session_key, plaintext, aad, nonce);
}

Roe<ByteVector> MessageCipher::Decrypt(const ByteVector& session_key, const EncryptedBlob& blob,
                                       const ByteVector& aad) {
  return pp::crypto::XChaCha20Poly1305::Open(session_key, blob, aad);
}

} // namespace pp::core
