#include "core/crypto/HybridKem.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/TypedBlob.h"
#include "core/types/CommonNames.h"

namespace pp::core {

Roe<HybridKemKeyPair> HybridKem::GenerateKeyPair() {
  auto keys = ::pp::crypto::MlKem::GenerateKeyPair();
  if (!keys) {
    return keys.error();
  }
  HybridKemKeyPair out;
  out.public_key = std::move(keys->public_key);
  out.private_key = std::move(keys->private_key);
  return out;
}

Roe<HybridKemKeyPair> HybridKem::GenerateKeyPairFromSeed(const ByteVector& coins) {
  auto keys = ::pp::crypto::MlKem::GenerateKeyPairFromSeed(coins);
  if (!keys) {
    return keys.error();
  }
  HybridKemKeyPair out;
  out.public_key = std::move(keys->public_key);
  out.private_key = std::move(keys->private_key);
  return out;
}

Roe<ByteVector> HybridKem::Encapsulate(const ByteVector& peer_public_key, std::string& key_init_b64_out) {
  auto encap = ::pp::crypto::MlKem::Encapsulate(peer_public_key);
  if (!encap) {
    return encap.error();
  }
  auto key_init = TypedKemCiphertext(encap->ciphertext);
  if (!key_init) {
    return key_init.error();
  }
  key_init_b64_out = Base64Encode(*key_init);
  return encap->shared_secret;
}

Roe<ByteVector> HybridKem::Decapsulate(const ByteVector& private_key, const std::string& key_init_b64) {
  const TypedRead ciphertext = ReadTypedBlobB64(::pp::crypto::BlobKind::kKemCiphertext, key_init_b64, "key_init");
  if (!ciphertext.ok()) {
    return ciphertext.ToError(); // an unknown KEM id is "update needed" (AppError::NewerFormat)
  }
  return ::pp::crypto::MlKem::Decapsulate(private_key, ciphertext.raw);
}

} // namespace pp::core
