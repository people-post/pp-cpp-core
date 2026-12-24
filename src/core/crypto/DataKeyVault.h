#pragma once

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoTypes.h"
#include "core/crypto/internal/DekKey.h"
#include "core/crypto/internal/PinKeyDeriver.h"

#include "common/Error.h"
#include "crypto/Secret.h"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * PIN-wrapped profile DEK vault (`vault.bin`).
 * Unlocked DEK lives in memory until Lock(); forgotten PIN → wipe profile (no recovery).
 *
 * The DEK is held as a secret (crypto::SecretArray), and so is the PIN-derived key that wraps it: both are wiped when
 * they go, on error paths too. A DEK handed in as ByteVector is taken in and its buffer wiped, whatever the call's
 * outcome; one handed out (Dek, UnwrapDekFromVaultBytes) is the caller's to wipe.
 */
class DataKeyVault {
public:
  explicit DataKeyVault(std::string vault_path, std::string profile_id);
  /** Wipes the unlocked DEK (as Lock): a vault dropped while unlocked leaves no key in freed memory. */
  ~DataKeyVault();
  DataKeyVault(const DataKeyVault& other);
  /** The moved-from vault is locked. */
  DataKeyVault(DataKeyVault&& other) noexcept;
  /** Assignments wipe the DEK they replace first. */
  DataKeyVault& operator=(const DataKeyVault& other);
  DataKeyVault& operator=(DataKeyVault&& other) noexcept;

  static std::string VaultPathForProfile(const std::string& profile_data_dir);
  static bool Exists(const std::string& vault_path);

  bool Exists() const;
  bool IsUnlocked() const { return dek_.has_value(); }
  const std::string& ProfileId() const { return profile_id_; }

  Roe<void> Create(std::string_view pin);
  /** New vault wrapping an existing DEK (link-device import). */
  Roe<void> CreateWithDek(std::string_view pin, ByteVector dek);
  /**
   * Wrap `dek` with `pin`. If a vault already exists, verifies `pin` first (this
   * device's PIN), then overwrites the wrap. Product link-device uses
   * `CreateWithDek` on an empty vault; this remains for tests / engine grafts.
   */
  Roe<void> ReplaceWithDek(std::string_view pin, ByteVector dek);
  Roe<void> Unlock(std::string_view pin);
  /**
   * DEK from `vault.bin` bytes (this vault's or a copy) and the profile id they are bound to.
   * Wrong PIN → Pin-category error; nothing is stored.
   */
  static Roe<ByteVector> UnwrapDekFromVaultBytes(const ByteVector& vault_bytes, std::string_view profile_id,
                                                 std::string_view pin);
  Roe<void> ChangePin(std::string_view old_pin, std::string_view new_pin);
  void Lock();

  /** Inject a DEK for tests without a vault file. */
  Roe<void> UnlockWithDek(ByteVector dek);

  Roe<ByteVector> Dek() const;
  /** Raw `vault.bin` bytes (header checked). */
  Roe<ByteVector> ReadVaultFile() const;
  /** Raw `vault.bin` bytes at `vault_path` (header checked): a read with no vault object, e.g. outside its owner's lock. */
  static Roe<ByteVector> ReadVaultFile(const std::string& vault_path);
  /**
   * `dek` wrapped under `pin` with a fresh salt, as whole `vault.bin` bytes bound to `profile_id`. The PIN derivation
   * (the slow part) runs here; nothing is written and no vault changes. WriteSealed stores the result.
   */
  static Roe<ByteVector> SealDek(std::span<const uint8_t> dek, std::string_view profile_id, std::string_view pin);
  /** Writes bytes from SealDek (header checked) atomically over `vault.bin`. The in-memory DEK is not touched. */
  Roe<void> WriteSealed(const ByteVector& vault_bytes) const;

private:
  using Key = DekKey;

  static Roe<Key> UnwrapKey(const ByteVector& vault_bytes, std::string_view profile_id, std::string_view pin);
  static Roe<ByteVector> BuildVaultBytes(const PinKdfParams& params, const ByteVector& wrapped_dek);
  Roe<void> WriteVaultFile(const PinKdfParams& params, const ByteVector& wrapped_dek) const;
  Roe<void> WrapAndStore(std::string_view pin, Key dek);
  Roe<ByteVector> WrapDek(const Key& kek, const Key& dek) const;

  std::string vault_path_;
  std::string profile_id_;
  std::optional<Key> dek_; // engaged only while unlocked, and then always set
};

} // namespace pp::core
