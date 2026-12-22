#include "core/crypto/ProfileSecretsEngine.h"

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"
#include "core/error/AppError.h"

#include "common/Logger.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <sodium.h>
#include <thread>
#include <utility>
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

void Wipe(ByteVector& bytes) {
  if (!bytes.empty()) {
    sodium_memzero(bytes.data(), bytes.size());
    bytes.clear();
  }
}

Error NotInitialized() {
  return AppError::Pin(Err::Pin::VaultUnavailable, "Profile secrets service not initialized");
}

Error ShutDownMeanwhile() {
  return AppError::Pin(Err::Pin::VaultUnavailable, "Profile secrets service shut down during the unlock");
}

Error LockedMeanwhile() {
  return AppError::Pin(Err::Pin::VaultUnavailable, "Profile locked during the unlock");
}

std::string FanOutBreachText(const char* call) {
  return std::string("ProfileSecretsEngine::") + call +
         " called from inside a DEK consumer's SetDek or ClearDek: the engine's lock is held there, so the call would "
         "hang. A consumer must not call the engine back (IsUnlocked, IsInitialized, ProfileDataDir and ProfileId "
         "excepted); post the work elsewhere";
}

void Notify(const std::function<void()>& callback) {
  if (callback) {
    callback();
  }
}

} // namespace

/** Marks this thread as running consumer calls (SetDek / ClearDek) for the scope: a call back in is a breach. */
class ProfileSecretsEngine::FanOutMark {
public:
  explicit FanOutMark(std::atomic<std::thread::id>& mark) : mark_(mark) { mark_.store(std::this_thread::get_id()); }
  ~FanOutMark() { mark_.store(std::thread::id()); }
  FanOutMark(const FanOutMark&) = delete;
  FanOutMark& operator=(const FanOutMark&) = delete;

private:
  std::atomic<std::thread::id>& mark_;
};

bool ProfileSecretsEngine::InsideFanOut() const {
  return fan_out_thread_.load() == std::this_thread::get_id();
}

Error ProfileSecretsEngine::FanOutBreach(const char* call) {
  const std::string text = FanOutBreachText(call);
  logging::getLogger("ProfileSecretsEngine").error << text;
  return Error(text);
}

void ProfileSecretsEngine::AbortOnFanOutBreach(const char* call) {
  const std::string text = FanOutBreachText(call);
  logging::getLogger("ProfileSecretsEngine").error << text;
  std::fprintf(stderr, "%s\n", text.c_str());
  std::fflush(stderr);
  std::abort(); // the alternative is a hang that names nothing
}

ProfileSecretsEngine::~ProfileSecretsEngine() = default;

Roe<void> ProfileSecretsEngine::Initialize(const std::string& profile_data_dir) {
  if (InsideFanOut()) {
    return FanOutBreach("Initialize");
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (initialized_) {
    return {};
  }

  profile_data_dir_ = profile_data_dir;
  profile_id_ = std::filesystem::path(profile_data_dir_).filename().string();
  if (profile_id_.empty()) {
    profile_id_ = "default";
  }

  vault_ = std::make_unique<DataKeyVault>(DataKeyVault::VaultPathForProfile(profile_data_dir_), profile_id_);
  ++generation_;
  unlocked_ = false;
  initialized_ = true;
  return {};
}

void ProfileSecretsEngine::Shutdown() {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("Shutdown");
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (!initialized_) {
    return;
  }
  ClearConsumerKeysLocked();
  dek_consumers_.clear();
  if (vault_) {
    vault_->Lock();
    vault_.reset();
  }
  ++generation_;
  unlocked_ = false;
  initialized_ = false;
  on_unlocked_ = nullptr;
}

bool ProfileSecretsEngine::HasVault() const {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("HasVault");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return vault_ && vault_->Exists();
}

bool ProfileSecretsEngine::NeedsUnlock() const {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("NeedsUnlock");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return initialized_ && vault_ && vault_->Exists() && !unlocked_;
}

void ProfileSecretsEngine::SetOnUnlocked(std::function<void()> callback) {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("SetOnUnlocked");
  }
  std::lock_guard<std::mutex> lock(mu_);
  on_unlocked_ = std::move(callback);
}

void ProfileSecretsEngine::RegisterDekConsumer(IDekConsumer* consumer) {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("RegisterDekConsumer");
  }
  if (consumer == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (std::find(dek_consumers_.begin(), dek_consumers_.end(), consumer) == dek_consumers_.end()) {
    dek_consumers_.push_back(consumer);
  }
}

void ProfileSecretsEngine::UnregisterDekConsumer(IDekConsumer* consumer) {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("UnregisterDekConsumer");
  }
  if (consumer == nullptr) {
    return;
  }
  // Taking the lock waits out a running fan-out: once this returns, the consumer is never called again. A consumer
  // holds the key only while registered: the leaving one's is cleared here, so no owner has to remember to.
  std::lock_guard<std::mutex> lock(mu_);
  const auto it = std::find(dek_consumers_.begin(), dek_consumers_.end(), consumer);
  if (it == dek_consumers_.end()) {
    return;
  }
  dek_consumers_.erase(it);
  const FanOutMark mark(fan_out_thread_);
  consumer->ClearDek();
}

ProfileSecretsEngine::Snapshot ProfileSecretsEngine::SnapshotLocked() const {
  return Snapshot{generation_, locks_, DataKeyVault::VaultPathForProfile(profile_data_dir_), profile_id_};
}

bool ProfileSecretsEngine::LockedSinceLocked(const Snapshot& snapshot) const {
  return locks_ != snapshot.locks;
}

bool ProfileSecretsEngine::SameRunLocked(const Snapshot& snapshot) const {
  return initialized_ && vault_ && generation_ == snapshot.generation;
}

void ProfileSecretsEngine::EnsureVaultLocked() {
  if (!vault_) {
    vault_ = std::make_unique<DataKeyVault>(DataKeyVault::VaultPathForProfile(profile_data_dir_), profile_id_);
  }
}

Roe<void> ProfileSecretsEngine::DistributeDekLocked(const ByteVector& dek) {
  const FanOutMark mark(fan_out_thread_);
  for (IDekConsumer* consumer : dek_consumers_) {
    if (consumer == nullptr) {
      continue;
    }
    if (auto set = consumer->SetDek(dek); !set) {
      Error error = set.error();
      // Which store refused: otherwise a right PIN that never opens is all the person sees.
      if (const std::string name = consumer->DekConsumerName(); !name.empty()) {
        error.message = name + " did not take the profile key: " + error.message;
      }
      return error;
    }
  }
  return {};
}

Roe<void> ProfileSecretsEngine::FanOutLocked() {
  auto dek = vault_->Dek();
  if (!dek) {
    return dek.error();
  }
  auto distributed = DistributeDekLocked(*dek);
  Wipe(*dek);
  if (!distributed) {
    return distributed.error();
  }
  unlocked_ = true;
  return {};
}

Roe<void> ProfileSecretsEngine::OpenAndFanOutLocked(ByteVector dek) {
  if (auto set = vault_->UnlockWithDek(std::move(dek)); !set) {
    return set.error();
  }
  if (auto fanned = FanOutLocked(); !fanned) {
    LockLocked();
    return fanned.error();
  }
  return {};
}

void ProfileSecretsEngine::ClearConsumerKeysLocked() {
  const FanOutMark mark(fan_out_thread_);
  for (IDekConsumer* consumer : dek_consumers_) {
    if (consumer != nullptr) {
      consumer->ClearDek();
    }
  }
}

void ProfileSecretsEngine::LockLocked() {
  // The keys go, the list stays: the next unlock reaches the same consumers (only Shutdown empties it).
  ClearConsumerKeysLocked();
  if (vault_) {
    vault_->Lock();
  }
  unlocked_ = false;
  ++locks_; // an unlock already under way does not commit over it
}

Roe<void> ProfileSecretsEngine::Unlock(const SecretText& pin) {
  if (InsideFanOut()) {
    return FanOutBreach("Unlock");
  }
  Snapshot snapshot;
  bool exists = false;
  bool opened_beside = false;
  std::function<void()> notify;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_) {
      return NotInitialized();
    }
    if (unlocked_) {
      return {};
    }
    if (pin.empty()) {
      return AppError::Pin(Err::Pin::Required, "PIN is required");
    }
    EnsureVaultLocked();
    if (vault_->IsUnlocked()) {
      // Opened beside the engine (a vault call of its own): the fan-out alone.
      if (auto fanned = FanOutLocked(); !fanned) {
        LockLocked();
        return fanned.error();
      }
      opened_beside = true;
      notify = on_unlocked_;
    } else {
      snapshot = SnapshotLocked();
      exists = vault_->Exists();
    }
  }
  if (opened_beside) {
    Notify(notify);
    return {};
  }

  // The slow part, outside the lock: the PIN derivation, or on a first run a new DEK sealed under the PIN.
  ByteVector dek;
  ByteVector sealed;
  if (exists) {
    auto bytes = DataKeyVault::ReadVaultFile(snapshot.vault_path);
    if (!bytes) {
      return bytes.error();
    }
    auto opened = DataKeyVault::UnwrapDekFromVaultBytes(*bytes, snapshot.profile_id, pin.Reveal());
    if (!opened) {
      return opened.error();
    }
    dek = std::move(*opened);
  } else {
    EnsureSodiumInit();
    dek.resize(kDataEncryptionKeySize);
    randombytes_buf(dek.data(), dek.size());
    auto made = DataKeyVault::SealDek(dek, snapshot.profile_id, pin.Reveal());
    if (!made) {
      Wipe(dek);
      return made.error();
    }
    sealed = std::move(*made);
  }

  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!SameRunLocked(snapshot)) {
      Wipe(dek);
      return ShutDownMeanwhile();
    }
    if (LockedSinceLocked(snapshot)) {
      Wipe(dek); // a Lock after this unlock began holds
      return LockedMeanwhile();
    }
    if (unlocked_) {
      Wipe(dek); // another unlock finished first
      return {};
    }
    if (!sealed.empty()) {
      if (vault_->Exists()) {
        Wipe(dek);
        return AppError::Pin(Err::Pin::VaultUnavailable, "Another unlock created the profile vault; try again");
      }
      if (auto written = vault_->WriteSealed(sealed); !written) {
        Wipe(dek);
        return written.error();
      }
    }
    if (auto opened = OpenAndFanOutLocked(std::move(dek)); !opened) {
      return opened.error();
    }
    notify = on_unlocked_;
  }
  Notify(notify);
  return {};
}

Roe<void> ProfileSecretsEngine::RedistributeUnlockedDek() {
  if (InsideFanOut()) {
    return FanOutBreach("RedistributeUnlockedDek");
  }
  std::function<void()> notify;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !vault_ || !vault_->IsUnlocked()) {
      return AppError::Pin(Err::Pin::VaultUnavailable, "Profile vault is not unlocked");
    }
    if (auto fanned = FanOutLocked(); !fanned) {
      LockLocked(); // as every failed fan-out: no consumer is left with a key the others lack
      return fanned.error();
    }
    notify = on_unlocked_;
  }
  Notify(notify);
  return {};
}

Roe<ByteVector> ProfileSecretsEngine::UnlockedDek() const {
  if (InsideFanOut()) {
    return FanOutBreach("UnlockedDek");
  }
  std::lock_guard<std::mutex> lock(mu_);
  if (!unlocked_ || !vault_) {
    return AppError::Pin(Err::Pin::Required, "Profile vault is locked");
  }
  return vault_->Dek();
}

void ProfileSecretsEngine::AttachGrace(std::unique_ptr<GraceUnlock> grace, std::function<GraceClock()> clock) {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("AttachGrace");
  }
  std::lock_guard<std::mutex> lock(mu_);
  grace_ = std::move(grace);
  grace_clock_ = std::move(clock);
}

bool ProfileSecretsEngine::GraceSupportedLocked() const {
  return grace_ && grace_clock_ && grace_->Supported();
}

bool ProfileSecretsEngine::GraceSupported() const {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("GraceSupported");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return GraceSupportedLocked();
}

Roe<GraceUnlock::Result> ProfileSecretsEngine::TryGraceUnlock() {
  if (InsideFanOut()) {
    return FanOutBreach("TryGraceUnlock");
  }
  GraceUnlock::Result missing;
  Snapshot snapshot;
  GraceUnlock* grace = nullptr;
  std::function<GraceClock()> clock;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !GraceSupportedLocked()) {
      return missing;
    }
    snapshot = SnapshotLocked();
    grace = grace_.get();
    clock = grace_clock_;
  }
  // The read (a keychain / file lookup), outside the lock.
  auto found = grace->TryUnlock(clock());
  if (!found) {
    return found.error();
  }
  // The result carries the DEK in the clear and callers only read `status`: wipe it on every way out.
  if (found->status != GraceUnlock::Status::Found) {
    Wipe(found->dek);
    return found;
  }
  std::function<void()> notify;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!SameRunLocked(snapshot)) {
      Wipe(found->dek);
      return ShutDownMeanwhile();
    }
    if (LockedSinceLocked(snapshot)) {
      Wipe(found->dek); // a Lock after the read or the prompt began holds
      return LockedMeanwhile();
    }
    if (unlocked_) {
      Wipe(found->dek);
      return found;
    }
    if (!vault_->Exists()) {
      Wipe(found->dek);
      grace->Forget();
      return missing;
    }
    ByteVector dek = std::move(found->dek);
    found->dek.clear();
    if (dek.size() != kDataEncryptionKeySize) {
      Wipe(dek);
      grace->Forget();
      return missing;
    }
    // The same tail as Unlock(): fan the DEK out, mark unlocked, tell the listener.
    if (auto opened = OpenAndFanOutLocked(std::move(dek)); !opened) {
      return opened.error();
    }
    notify = on_unlocked_;
  }
  Notify(notify);
  return found;
}

Roe<void> ProfileSecretsEngine::RememberGrace(const int minutes) {
  if (InsideFanOut()) {
    return FanOutBreach("RememberGrace");
  }
  GraceUnlock* grace = nullptr;
  std::function<GraceClock()> clock;
  ByteVector dek;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!GraceSupportedLocked()) {
      return {};
    }
    if (!vault_ || !vault_->IsUnlocked()) {
      return AppError::Pin(Err::Pin::VaultUnavailable, "Profile vault is not unlocked");
    }
    auto held = vault_->Dek();
    if (!held) {
      return held.error();
    }
    dek = std::move(*held);
    grace = grace_.get();
    clock = grace_clock_;
  }
  auto remembered = grace->Remember(dek, minutes, clock());
  Wipe(dek);
  return remembered;
}

Roe<void> ProfileSecretsEngine::TouchGrace(const int minutes) {
  if (InsideFanOut()) {
    return FanOutBreach("TouchGrace");
  }
  GraceUnlock* grace = nullptr;
  std::function<GraceClock()> clock;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!GraceSupportedLocked()) {
      return {};
    }
    grace = grace_.get();
    clock = grace_clock_;
  }
  return grace->Touch(minutes, clock());
}

Roe<void> ProfileSecretsEngine::ApplyGraceWindow(const int minutes) {
  if (InsideFanOut()) {
    return FanOutBreach("ApplyGraceWindow");
  }
  if (!GraceIsOn(minutes)) {
    ForgetGrace();
    return {};
  }
  if (!IsUnlocked()) {
    return {};
  }
  return RememberGrace(minutes);
}

void ProfileSecretsEngine::ForgetGrace() {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("ForgetGrace");
  }
  GraceUnlock* grace = nullptr;
  {
    std::lock_guard<std::mutex> lock(mu_);
    grace = grace_.get();
  }
  if (grace != nullptr) {
    grace->Forget();
  }
}

void ProfileSecretsEngine::AttachBiometric(std::unique_ptr<BiometricUnlock> biometric) {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("AttachBiometric");
  }
  std::lock_guard<std::mutex> lock(mu_);
  biometric_ = std::move(biometric);
}

bool ProfileSecretsEngine::BiometricSupportedLocked() const {
  return biometric_ && biometric_->Supported();
}

bool ProfileSecretsEngine::BiometricSupported() const {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("BiometricSupported");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return BiometricSupportedLocked();
}

bool ProfileSecretsEngine::BiometricEnabled() const {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("BiometricEnabled");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return BiometricSupportedLocked() && biometric_->Enabled();
}

Roe<BiometricUnlock::Result> ProfileSecretsEngine::TryBiometricUnlock(const std::string& prompt) {
  if (InsideFanOut()) {
    return FanOutBreach("TryBiometricUnlock");
  }
  BiometricUnlock::Result missing;
  Snapshot snapshot;
  BiometricUnlock* biometric = nullptr;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !BiometricSupportedLocked()) {
      return missing;
    }
    snapshot = SnapshotLocked();
    biometric = biometric_.get();
  }
  // The system prompt blocks until answered: outside the lock, so Lock and the other calls go on meanwhile.
  auto found = biometric->TryUnlock(prompt);
  if (!found) {
    return found.error();
  }
  // The same handling as TryGraceUnlock: the DEK is wiped on every way out. Nothing on disk can check it against
  // the vault without the PIN, so the vault's own size check is the check; the DEK-replacing paths Disable.
  if (found->status != BiometricUnlock::Status::Found) {
    Wipe(found->dek);
    return found;
  }
  std::function<void()> notify;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!SameRunLocked(snapshot)) {
      Wipe(found->dek);
      return ShutDownMeanwhile();
    }
    if (LockedSinceLocked(snapshot)) {
      Wipe(found->dek); // a Lock after the read or the prompt began holds
      return LockedMeanwhile();
    }
    if (unlocked_) {
      Wipe(found->dek);
      return found;
    }
    if (!vault_->Exists()) {
      Wipe(found->dek);
      biometric->Disable();
      return missing;
    }
    ByteVector dek = std::move(found->dek);
    found->dek.clear();
    if (dek.size() != kDataEncryptionKeySize) {
      Wipe(dek);
      biometric->Disable();
      return missing;
    }
    if (auto opened = OpenAndFanOutLocked(std::move(dek)); !opened) {
      return opened.error();
    }
    notify = on_unlocked_;
  }
  Notify(notify);
  return found;
}

Roe<void> ProfileSecretsEngine::EnableBiometric(std::string_view pin) {
  if (InsideFanOut()) {
    return FanOutBreach("EnableBiometric");
  }
  Snapshot snapshot;
  BiometricUnlock* biometric = nullptr;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !vault_) {
      return NotInitialized();
    }
    if (!BiometricSupportedLocked()) {
      return Error("Biometric unlock is not supported on this device");
    }
    snapshot = SnapshotLocked();
    biometric = biometric_.get();
  }
  // Opens the vault on the side (as VerifyPin), outside the lock.
  auto bytes = DataKeyVault::ReadVaultFile(snapshot.vault_path);
  if (!bytes) {
    return bytes.error();
  }
  auto dek = DataKeyVault::UnwrapDekFromVaultBytes(*bytes, snapshot.profile_id, pin);
  if (!dek) {
    return dek.error();
  }
  auto enabled = biometric->Enable(*dek);
  Wipe(*dek);
  return enabled;
}

void ProfileSecretsEngine::DisableBiometric() {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("DisableBiometric");
  }
  BiometricUnlock* biometric = nullptr;
  {
    std::lock_guard<std::mutex> lock(mu_);
    biometric = biometric_.get();
  }
  if (biometric != nullptr) {
    biometric->Disable();
  }
}

Roe<void> ProfileSecretsEngine::VerifyPin(std::string_view pin) const {
  if (InsideFanOut()) {
    return FanOutBreach("VerifyPin");
  }
  Snapshot snapshot;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !vault_) {
      return NotInitialized();
    }
    snapshot = SnapshotLocked();
  }
  // The KEK derivation and DEK unwrap Unlock() does, on the file alone and outside the lock: the state stays.
  auto bytes = DataKeyVault::ReadVaultFile(snapshot.vault_path);
  if (!bytes) {
    return bytes.error();
  }
  auto dek = DataKeyVault::UnwrapDekFromVaultBytes(*bytes, snapshot.profile_id, pin);
  if (!dek) {
    return dek.error();
  }
  Wipe(*dek);
  return {};
}

Roe<void> ProfileSecretsEngine::ChangePin(std::string_view current_pin, std::string_view new_pin) {
  if (InsideFanOut()) {
    return FanOutBreach("ChangePin");
  }
  Snapshot snapshot;
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!initialized_ || !vault_) {
      return NotInitialized();
    }
    snapshot = SnapshotLocked();
  }
  // Both derivations outside the lock: the current PIN opens the file, the new one seals the same DEK.
  auto before = DataKeyVault::ReadVaultFile(snapshot.vault_path);
  if (!before) {
    return before.error();
  }
  auto dek = DataKeyVault::UnwrapDekFromVaultBytes(*before, snapshot.profile_id, current_pin);
  if (!dek) {
    return dek.error();
  }
  auto sealed = DataKeyVault::SealDek(*dek, snapshot.profile_id, new_pin);
  Wipe(*dek);
  if (!sealed) {
    return sealed.error();
  }
  {
    std::lock_guard<std::mutex> lock(mu_);
    if (!SameRunLocked(snapshot)) {
      return ShutDownMeanwhile();
    }
    // Written only over the file the current PIN opened: two changes at once do not both "succeed".
    auto now = vault_->ReadVaultFile();
    if (!now || *now != *before) {
      return AppError::Pin(Err::Pin::VaultUnavailable, "The PIN changed meanwhile; try again");
    }
    if (auto written = vault_->WriteSealed(*sealed); !written) {
      return written.error();
    }
  }
  ForgetGrace();
  return {};
}

void ProfileSecretsEngine::Lock() {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("Lock");
  }
  std::lock_guard<std::mutex> lock(mu_);
  LockLocked();
}

DataKeyVault* ProfileSecretsEngine::Vault() {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("Vault");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return vault_.get();
}

const DataKeyVault* ProfileSecretsEngine::Vault() const {
  if (InsideFanOut()) {
    AbortOnFanOutBreach("Vault");
  }
  std::lock_guard<std::mutex> lock(mu_);
  return vault_.get();
}

} // namespace pp::core
