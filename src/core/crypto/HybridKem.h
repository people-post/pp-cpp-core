#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"

#include "crypto/MlKem.h"

#include <cstddef>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/** ML-KEM-768 sizes — aliases kept for call-site stability (`HybridKem` name). */
inline constexpr size_t kHybridKemPublicKeyBytes = ::pp::crypto::kMlKem768PublicKeyBytes;
inline constexpr size_t kHybridKemCiphertextBytes = ::pp::crypto::kMlKem768CiphertextBytes;
inline constexpr size_t kHybridKemSharedSecretBytes = ::pp::crypto::kMlKem768SharedSecretBytes;
inline constexpr size_t kHybridKemPrivateKeyBytes = ::pp::crypto::kMlKem768PrivateKeyBytes;

struct HybridKemKeyPair {
  ByteVector public_key;
  ByteVector private_key;
};

/**
 * ML-KEM-768 encaps/decaps for `e2e_public` key_init.
 * Class name kept for call-site stability; wraps pp::crypto::MlKem + base64 wire encoding. The key_init is a typed KEM
 * ciphertext (docs/contracts/SIGNED_EXTENSIONS.md § Typed blobs; envelope v4, release-compatibility SIGNED_FORMATS
 * § 2.1): the KEM id (1, ml-kem-768), then the 1088-byte ciphertext, in standard base64.
 */
class HybridKem {
public:
  static Roe<HybridKemKeyPair> GenerateKeyPair();
  /** Deterministic ML-KEM-768 from 64-byte coins. */
  static Roe<HybridKemKeyPair> GenerateKeyPairFromSeed(const ByteVector& coins);
  static Roe<ByteVector> Encapsulate(const ByteVector& peer_public_key, std::string& key_init_b64_out);
  static Roe<ByteVector> Decapsulate(const ByteVector& private_key, const std::string& key_init_b64);
};

} // namespace pp::core
