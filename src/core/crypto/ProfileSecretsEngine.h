#pragma once

#include "core/base/Secret.h"

#include "core/crypto/BiometricUnlock.h"
#include "core/crypto/CryptoTypes.h"
#include "core/crypto/DataKeyVault.h"
#include "core/crypto/GraceUnlock.h"
#include "core/crypto/IDekConsumer.h"

#include "common/Error.h"

#include <functional>
#include <memory>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Profile PIN vault and DEK fan-out — app-owned; independent of messaging. The app or host owns one per profile; not a
 * singleton.
 *
 * Threads: not thread-safe. Calls must not overlap: the owner serialises every call, the consumer registrations
 * included (one thread, or one sequenced lane; a blocking call such as TryBiometricUnlock moves the whole engine to
 * that lane for its duration, not just the call). A consumer's SetDek and ClearDek run on the calling thread, inside
 * Unlock, TryGraceUnlock, TryBiometricUnlock, RedistributeUnlockedDek, Lock and Shutdown; a consumer must not register
 * or unregister from inside them. The SetOnUnlocked callback runs on the calling thread too, after the fan-out. Lock
 * clears every consumer's key and keeps the list, so the next unlock reaches the same consumers; it is also how a
 * failed unlock ends. Shutdown clears every consumer and then empties the list. A consumer registers once and
 * unregisters (or the list is emptied) before it is destroyed.
 */
class ProfileSecretsEngine {
public:
  ProfileSecretsEngine() = default;

  Roe<void> Initialize(const std::string& profile_data_dir);
  void Shutdown();
  bool IsInitialized() const { return initialized_; }

  bool HasVault() const;
  /** Vault exists on disk but DEK not yet distributed to consumers. */
  bool NeedsUnlock() const;
  bool IsUnlocked() const { return unlocked_; }

  /** Create vault (if missing) or unlock with PIN, then fan out DEK to consumers. */
  Roe<void> Unlock(const SecretText& pin);
  /** Clears every consumer's DEK and locks the vault; the consumers stay registered for the next unlock. */
  void Lock();
  /** Whether `pin` opens the vault (a wrong one is a Pin-category error); the unlocked state does not change. */
  Roe<void> VerifyPin(std::string_view pin) const;

  // --- PIN grace window. Without AttachGrace every call here is a no-op. ---
  /** The grace entry and the clock it is judged by. */
  void AttachGrace(std::unique_ptr<GraceUnlock> grace, std::function<GraceClock()> clock);
  bool GraceSupported() const;
  /** Window still open → the vault is unlocked with its DEK and fanned out as after Unlock(). Only `status` is
   *  meaningful: the result's `dek` is wiped and empty. */
  Roe<GraceUnlock::Result> TryGraceUnlock();
  /** After a PIN unlock: keep the unlocked DEK for `minutes` (0 forgets). A failure is reported, never fatal. */
  Roe<void> RememberGrace(int minutes);
  /** Moves the window's end to now + minutes; nothing without an entry. */
  Roe<void> TouchGrace(int minutes);
  /** A new window length from Settings: off forgets; on writes (or refreshes) the entry from the unlocked vault, so
   *  the choice holds without another PIN entry. A locked vault leaves it to the next PIN unlock. */
  Roe<void> ApplyGraceWindow(int minutes);
  void ForgetGrace();
  // --- Face / fingerprint unlock. Without AttachBiometric every call here is a no-op / Missing. ---
  void AttachBiometric(std::unique_ptr<BiometricUnlock> biometric);
  /** The device and store can hold the biometric entry. */
  bool BiometricSupported() const;
  /** Supported and `biometric.bin` exists. */
  bool BiometricEnabled() const;
  /**
   * Shows the system prompt (blocks: never on the UI thread). Found → the vault is unlocked with the DEK and fanned
   * out as after Unlock(); a DEK the vault does not take, or no vault, deletes both pieces and answers Missing. Only
   * `status` and `code` are meaningful: the result's `dek` is wiped and empty.
   */
  Roe<BiometricUnlock::Result> TryBiometricUnlock(const std::string& prompt);
  /** Opens the vault with `pin` on the side (as VerifyPin) and seals its DEK for biometric unlock. */
  Roe<void> EnableBiometric(std::string_view pin);
  /** Deletes both pieces. Every path that replaces the DEK must call it (biometric.bin cannot be checked). */
  void DisableBiometric();

  /** DataKeyVault::ChangePin, then ForgetGrace on success. */
  Roe<void> ChangePin(std::string_view current_pin, std::string_view new_pin);

  /** Re-fan the currently unlocked vault DEK (after link-device wrap of a shared DEK). */
  Roe<void> RedistributeUnlockedDek();

  DataKeyVault* Vault();
  const DataKeyVault* Vault() const;

  const std::string& ProfileDataDir() const { return profile_data_dir_; }
  const std::string& ProfileId() const { return profile_id_; }

  void RegisterDekConsumer(IDekConsumer* consumer);
  void UnregisterDekConsumer(IDekConsumer* consumer);

  void SetOnUnlocked(std::function<void()> callback);

private:
  Roe<void> DistributeDek(const ByteVector& dek);
  void ClearConsumerKeys();
  void NotifyUnlocked();

  std::string profile_data_dir_;
  std::string profile_id_;
  std::unique_ptr<DataKeyVault> vault_;
  std::unique_ptr<GraceUnlock> grace_;
  std::function<GraceClock()> grace_clock_;
  std::unique_ptr<BiometricUnlock> biometric_;
  std::vector<IDekConsumer*> dek_consumers_;
  std::function<void()> on_unlocked_;
  bool initialized_ = false;
  bool unlocked_ = false;
};

} // namespace pp::core
