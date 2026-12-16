#pragma once

#include "core/crypto/CryptoTypes.h"

#include "common/Error.h"

#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * What a recovery seed derives, each under its own HKDF-SHA256 label (salt `pp-browser-recovery-v1`): the account keys,
 * the account locker's encryption key and signing key (the locker's id is the hash of that signing key's public
 * half, so a provider checks a write with no account knowledge), and the account's relay operator key (the one-key
 * operator set that certifies the account's own nodes, pp-specs CLAIM.md: restored with the account, so a new phone
 * still certifies them). Labels and outputs are frozen: pp-specs vectors/recovery_seed_vectors.json.
 * Device keys are not derived — each device mints its own.
 */
struct RecoveryKeys {
  ByteVector account_ml_dsa_seed;  // 32 — MlDsa::GenerateKeyPairFromSeed
  ByteVector account_ml_kem_coins; // 64 — HybridKem::GenerateKeyPairFromSeed
  ByteVector locker_key;           // 32 — AEAD key of locker snapshots
  ByteVector locker_signing_seed;  // 32 — MlDsa::GenerateKeyPairFromSeed; signs snapshots
  ByteVector relay_operator_seed;  // 32 — MlDsa::GenerateKeyPairFromSeed; the operator set of the account's own nodes
};

/** A fresh 256-bit recovery seed (OS randomness). */
ByteVector GenerateRecoverySeed();

/** The keys a 32-byte recovery seed derives; the same seed always derives the same keys. */
Roe<RecoveryKeys> DeriveRecoveryKeys(const ByteVector& seed);

} // namespace pp::core
