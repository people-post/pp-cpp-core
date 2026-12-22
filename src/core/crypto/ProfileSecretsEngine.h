#pragma once

#include "core/base/Secret.h"

#include "core/crypto/BiometricUnlock.h"
#include "core/crypto/CryptoTypes.h"
#include "core/crypto/DataKeyVault.h"
#include "core/crypto/GraceUnlock.h"
#include "core/crypto/IDekConsumer.h"

#include "common/Error.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Profile PIN vault and DEK fan-out — app-owned; independent of messaging. The app or host owns one per profile; not a
 * singleton.
 *
 * Threads: any call may come from any thread. One mutex guards the state, the consumer list and the fan-out; the slow
 * work runs outside it: the PIN derivation (and a first run's new vault), the face / fingerprint prompt and the grace
 * read. So a Lock on the UI thread waits at most for one fan-out, never for a prompt or a derivation. Calls that change
 * the state commit one at a time; an unlock that finds the engine unlocked by another when it commits leaves it so. A
 * Lock holds against an unlock already under way: one whose slow part spans a Lock does not commit and answers a
 * "locked meanwhile" error (so a prompt left on screen cannot unlock a profile locked after it appeared).
 *
 * A consumer's SetDek and ClearDek run on the calling thread with that lock held, inside Unlock, TryGraceUnlock,
 * TryBiometricUnlock, RedistributeUnlockedDek, Lock, UnregisterDekConsumer and Shutdown. They must not call the engine
 * (IsUnlocked, IsInitialized, ProfileDataDir and ProfileId excepted), nor take a lock that another thread holds while
 * it calls the engine. A call back in from the same thread fails at once, in every build, instead of hanging: an error
 * that names the rule, or a logged abort from a call that returns nothing. A SetDek that does slow work (a schema
 * upgrade) holds the engine's lock meanwhile: every other engine caller waits for it. Register and Unregister wait for
 * a running fan-out: once UnregisterDekConsumer returns, that consumer is never called again. A consumer holds the key
 * only while registered: UnregisterDekConsumer clears the leaving consumer's key (its ClearDek), so a store flushes
 * what needs the key before it unregisters. A consumer registers once and unregisters (or the list is emptied) before
 * it is destroyed. Lock clears every consumer's key and keeps the list, so the next unlock reaches the same consumers;
 * it is also how a failed unlock ends. Shutdown clears every consumer and then empties the list. The SetOnUnlocked
 * callback runs on the calling thread after the fan-out, outside the lock.
 *
 * Set-up calls (AttachGrace, AttachBiometric) come before the engine is shared between threads; ProfileDataDir and
 * ProfileId are fixed from Initialize to Shutdown.
 */
class ProfileSecretsEngine {
public:
  ProfileSecretsEngine() = default;
  /** Without Shutdown: the vault's DEK is wiped (DataKeyVault's destructor) and no consumer is called (they may be
   *  gone by then). A host still calls Shutdown so that the consumers' keys are cleared. */
  ~ProfileSecretsEngine();
  ProfileSecretsEngine(const ProfileSecretsEngine&) = delete;
  ProfileSecretsEngine& operator=(const ProfileSecretsEngine&) = delete;

  Roe<void> Initialize(const std::string& profile_data_dir);
  void Shutdown();
  bool IsInitialized() const { return initialized_.load(); }

  bool HasVault() const;
  /** Vault exists on disk but DEK not yet distributed to consumers. */
  bool NeedsUnlock() const;
  bool IsUnlocked() const { return unlocked_.load(); }

  /** Create vault (if missing) or unlock with PIN, then fan out DEK to consumers. A consumer that refuses the DEK
   *  locks again, and the error names it (IDekConsumer::DekConsumerName). */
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

  /** Re-fan the currently unlocked vault DEK (after link-device wrap of a shared DEK). A refusal locks again. */
  Roe<void> RedistributeUnlockedDek();
  /** A copy of the unlocked DEK (a Pin-category Required error while locked). The caller wipes it. */
  Roe<ByteVector> UnlockedDek() const;

  /**
   * Deprecated: the vault itself, outside the engine's lock (a call on it races every engine call on another thread).
   * Use VerifyPin to check a PIN, UnlockedDek for the key, HasVault / IsUnlocked for the state, Unlock for a first
   * run's vault. Kept until the callers have moved.
   */
  DataKeyVault* Vault();
  /** Deprecated with Vault(). */
  const DataKeyVault* Vault() const;

  const std::string& ProfileDataDir() const { return profile_data_dir_; }
  const std::string& ProfileId() const { return profile_id_; }

  void RegisterDekConsumer(IDekConsumer* consumer);
  void UnregisterDekConsumer(IDekConsumer* consumer);

  /**
   * Called on the unlocking thread after each successful fan-out, outside the lock. The callback is copied under the
   * lock and called after it, so it may still run once just after SetOnUnlocked(nullptr) or Shutdown returned: its
   * owner tolerates that (or only posts from it), and never captures what may be gone by then.
   */
  void SetOnUnlocked(std::function<void()> callback);

private:
  class FanOutMark;
  /** This thread is running consumer calls (SetDek / ClearDek) with the lock held: a call back in is a breach. */
  bool InsideFanOut() const;
  /** A breach that returns: logged, and the error names the rule and `call`. */
  static Error FanOutBreach(const char* call);
  /** A breach in a call that returns nothing: logged, then abort (the alternative is a hang that names nothing). */
  [[noreturn]] static void AbortOnFanOutBreach(const char* call);

  /** What an unlock reads under the lock before its slow part. */
  struct Snapshot {
    uint64_t generation = 0;
    uint64_t locks = 0;
    std::string vault_path;
    std::string profile_id;
  };

  // Each *Locked function runs with mu_ held.
  Snapshot SnapshotLocked() const;
  bool SameRunLocked(const Snapshot& snapshot) const;
  /** A Lock (or a failed fan-out's) came after the snapshot: the unlock that took it must not commit. */
  bool LockedSinceLocked(const Snapshot& snapshot) const;
  void EnsureVaultLocked();
  bool GraceSupportedLocked() const;
  bool BiometricSupportedLocked() const;
  Roe<void> DistributeDekLocked(const ByteVector& dek);
  /** Every consumer gets the open vault's DEK, then the engine is unlocked. */
  Roe<void> FanOutLocked();
  /** The vault takes `dek` (wiped) and fans it out; a refusal locks again. */
  Roe<void> OpenAndFanOutLocked(ByteVector dek);
  void ClearConsumerKeysLocked();
  void LockLocked();

  std::string profile_data_dir_;
  std::string profile_id_;
  std::unique_ptr<DataKeyVault> vault_;
  std::unique_ptr<GraceUnlock> grace_;
  std::function<GraceClock()> grace_clock_;
  std::unique_ptr<BiometricUnlock> biometric_;
  std::vector<IDekConsumer*> dek_consumers_;
  std::function<void()> on_unlocked_;
  uint64_t generation_ = 0; ///< Moves on each Initialize and Shutdown: a slow part that spans one does not commit
  uint64_t locks_ = 0;      ///< Moves on each lock: an unlock whose slow part spans one answers "locked meanwhile"
  mutable std::mutex mu_;
  std::atomic<std::thread::id> fan_out_thread_{}; ///< The thread running consumer calls, or none
  std::atomic<bool> initialized_{false};
  std::atomic<bool> unlocked_{false};
};

} // namespace pp::core
