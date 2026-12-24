#include "core/crypto/FileCipher.h"

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/EncryptedPayload.h"
#include "core/crypto/MessageCipher.h"
#include "crypto/Aead.h"
#include <sodium.h>
#include <algorithm>
#include "core/types/CommonNames.h"

namespace pp::core {

std::string FileCipher::BuildAad(std::string_view purpose, std::string_view profile_id, const uint8_t schema_version) {
  return std::string(purpose) + "|" + std::string(profile_id) + "|" + std::to_string(schema_version);
}

Roe<ByteVector> FileCipher::Encrypt(std::span<const uint8_t> dek, std::span<const uint8_t> plaintext,
                                    std::string_view aad) {
  if (dek.size() != kDataEncryptionKeySize) {
    return Error("Invalid DEK size");
  }
  EnsureSodiumInit();
  auto nonce = MessageCipher::GenerateNonce();
  if (!nonce) {
    return nonce.error();
  }
  if (nonce->size() != kAeadNonceSize || dek.size() != crypto_aead_xchacha20poly1305_ietf_keybytes()) {
    return Error("Invalid key or nonce size");
  }
  // Sealed straight into the output (version, nonce, ciphertext + tag): one buffer, however large the file.
  // Same bytes as EncryptedPayload::EncodeBlob over a MessageCipher::Encrypt result.
  ByteVector out(1 + kAeadNonceSize + plaintext.size() + crypto_aead_xchacha20poly1305_ietf_abytes());
  out[0] = kEncryptedPayloadVersion;
  std::copy(nonce->begin(), nonce->end(), out.begin() + 1);
  unsigned long long length = 0;
  if (crypto_aead_xchacha20poly1305_ietf_encrypt(out.data() + 1 + kAeadNonceSize, &length, plaintext.data(),
                                                 plaintext.size(), reinterpret_cast<const unsigned char*>(aad.data()),
                                                 aad.size(), nullptr, nonce->data(), dek.data()) != 0) {
    return Error("AEAD encrypt failed");
  }
  out.resize(1 + kAeadNonceSize + static_cast<size_t>(length));
  return out;
}

Roe<ByteVector> FileCipher::Decrypt(std::span<const uint8_t> dek, const ByteVector& blob, std::string_view aad) {
  return Decrypt(dek, ByteVector(blob), aad);
}

Roe<ByteVector> FileCipher::Decrypt(std::span<const uint8_t> dek, ByteVector&& blob, std::string_view aad) {
  if (dek.size() != kDataEncryptionKeySize) {
    return Error("Invalid DEK size");
  }
  auto decoded = EncryptedPayload::DecodeBlob(std::move(blob));
  if (!decoded) {
    return decoded.error();
  }
  ByteVector& text = decoded->ciphertext;
  const std::span<const uint8_t> aad_bytes(reinterpret_cast<const uint8_t*>(aad.data()), aad.size());
  auto length = pp::crypto::XChaCha20Poly1305::OpenInto(dek, decoded->nonce, text, aad_bytes, text);
  if (!length) {
    return length.error();
  }
  text.resize(*length);
  return std::move(text);
}

} // namespace pp::core
