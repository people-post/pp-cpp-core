#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"

#include <string_view>

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * What a recovery seed derives, each under its own HKDF-SHA256 label (salt `pp-browser-recovery-v1`): the account keys,
 * the account locker's encryption key and signing key (the locker's id is the hash of that signing key's public
 * half, so a provider checks a write with no account knowledge), and a relay operator key per node
 * (DeriveRelayOperatorSeed). Labels and outputs are frozen: pp-specs vectors/recovery_seed_vectors.json.
 * Device keys are not derived — each device mints its own.
 */
struct RecoveryKeys {
  ByteVector account_ml_dsa_seed;  // 32 — MlDsa::GenerateKeyPairFromSeed
  ByteVector account_ml_kem_coins; // 64 — HybridKem::GenerateKeyPairFromSeed
  ByteVector locker_key;           // 32 — AEAD key of locker snapshots
  ByteVector locker_signing_seed;  // 32 — MlDsa::GenerateKeyPairFromSeed; signs snapshots
  /**
   * 32 — one operator key for all of the account's nodes (label `relay-operator`). Deprecated: each node has its own
   * (DeriveRelayOperatorSeed); this goes at a later major (kept in v8.0.0). No app uses it.
   */
  ByteVector relay_operator_seed;
};

/** A fresh 256-bit recovery seed (OS randomness). */
ByteVector GenerateRecoverySeed();

/** The keys a 32-byte recovery seed derives; the same seed always derives the same keys. */
Roe<RecoveryKeys> DeriveRecoveryKeys(const ByteVector& seed);

/**
 * The seed (32 bytes, MlDsa::GenerateKeyPairFromSeed) of the one-key operator set that certifies the node at `peer_id`
 * (pp-specs CLAIM.md): label `relay-operator:` and the PeerId's text exactly as the claim code carries it, so each
 * node has its own key and an account restored on a new device still certifies its nodes. Refused: a seed that is not
 * 32 bytes, or `peer_id` not an ML-DSA PeerId's form (IsMlDsaPeerIdForm).
 */
Roe<ByteVector> DeriveRelayOperatorSeed(const ByteVector& seed, std::string_view peer_id);

} // namespace pp::core
