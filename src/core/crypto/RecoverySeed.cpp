#include "core/crypto/RecoverySeed.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/PeerIdForm.h"
#include "core/crypto/RecoveryPhrase.h"
#include "core/crypto/internal/HkdfPrk.h"

#include <cstring>
#include <sodium.h>
#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

// Frozen: every recovery phrase written down derives its keys under this exact salt, so it keeps its historical text
// (an app's former name); never change it.
constexpr const char kRecoveryHkdfSalt[] = "pp-browser-recovery-v1";
constexpr const char kAccountMlDsaInfo[] = "account-ml-dsa";
constexpr const char kAccountMlKemInfo[] = "account-ml-kem";
constexpr const char kLockerKeyInfo[] = "locker-key";
constexpr const char kLockerSigningInfo[] = "locker-signing";
// `relay-operator` (one operator key for all of an account's nodes, v7.3.0 to v8) is retired and never reused: each
// node has its own, below. Its outputs stay in the vectors file (recovery_seed_test derives it there).
/** Followed by the node's PeerId (DeriveRelayOperatorSeed). */
constexpr const char kRelayOperatorNodeInfoPrefix[] = "relay-operator:";

Roe<ByteVector> Expand(const HkdfPrk& prk, const std::string& info, size_t length) {
  ByteVector out(length);
  if (crypto_kdf_hkdf_sha256_expand(out.data(), out.size(), info.data(), info.size(), prk.View().data()) != 0) {
    return Error("recovery seed HKDF expand failed: " + info);
  }
  return out;
}

/** The seed's HKDF-SHA256 pseudorandom key under the recovery salt. */
Roe<HkdfPrk> Extract(const ByteVector& seed) {
  if (seed.size() != kRecoverySeedBytes) {
    return Error("recovery seed must be 32 bytes");
  }
  auto prk = ExtractPrk(kRecoveryHkdfSalt, seed);
  if (!prk) {
    return Error("recovery seed HKDF extract failed");
  }
  return std::move(*prk);
}

} // namespace

ByteVector GenerateRecoverySeed() {
  EnsureSodiumInit();
  ByteVector seed(kRecoverySeedBytes);
  randombytes_buf(seed.data(), seed.size());
  return seed;
}

Roe<RecoveryKeys> DeriveRecoveryKeys(const ByteVector& seed) {
  const auto prk = Extract(seed);
  if (!prk) {
    return prk.error();
  }
  RecoveryKeys keys;
  struct Part {
    ByteVector* out;
    const char* info;
    size_t length;
  };
  const Part parts[] = {
      {&keys.account_ml_dsa_seed, kAccountMlDsaInfo, 32},
      {&keys.account_ml_kem_coins, kAccountMlKemInfo, 64},
      {&keys.locker_key, kLockerKeyInfo, 32},
      {&keys.locker_signing_seed, kLockerSigningInfo, 32},
  };
  for (const Part& part : parts) {
    auto expanded = Expand(*prk, part.info, part.length);
    if (!expanded) {
      return expanded.error();
    }
    *part.out = std::move(*expanded);
  }
  return keys;
}

Roe<ByteVector> DeriveRelayOperatorSeed(const ByteVector& seed, const std::string_view peer_id) {
  if (!IsMlDsaPeerIdForm(peer_id)) {
    return Error("relay operator seed: not a PeerId");
  }
  const auto prk = Extract(seed);
  if (!prk) {
    return prk.error();
  }
  return Expand(*prk, std::string(kRelayOperatorNodeInfoPrefix) + std::string(peer_id), 32);
}

} // namespace pp::core
