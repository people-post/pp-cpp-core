#pragma once

#include <cstddef>
#include <cstdint>

namespace pp::core {

inline constexpr uint8_t kAadVersion = 1;
inline constexpr uint8_t kEncryptedPayloadVersion = 1;

inline constexpr size_t kMasterPskSize = 32;
inline constexpr size_t kSessionKeySize = 32;
inline constexpr size_t kDataEncryptionKeySize = 32;
inline constexpr size_t kAeadNonceSize = 24;
inline constexpr size_t kPskFingerprintSize = 32;

inline constexpr uint8_t kVaultFileVersion = 1;

/**
 * PIN grace window "Always": the `unlock_grace_minutes` sentinel for a window that never runs out within a boot (the
 * phone's own lock is the lock). The store entry then carries `expires_mono = INT64_MAX`; its boot id is still checked,
 * so a restart asks for the PIN once. Positive values are minutes, 0 is off.
 */
inline constexpr int kUnlockGraceAlways = -1;
/** True for the "Always" sentinel. */
inline constexpr bool GraceIsAlways(const int minutes) {
  return minutes == kUnlockGraceAlways;
}
/** True when a window is wanted at all: positive minutes or "Always" (0 and any other value are off). */
inline constexpr bool GraceIsOn(const int minutes) {
  return minutes > 0 || GraceIsAlways(minutes);
}

// Frozen wire / disk values: released peers and stored identities depend on these exact bytes, so they keep their
// historical text (an app's former name); never change them.
inline constexpr const char* kHkdfSalt = "pp-browser-msg-v1";
inline constexpr const char* kAutoKeyHkdfInfoPrefix = "auto-key-v1|channel:";

/**
 * HKDF salt and labels for a serving node's deterministic identity (its identity seed). Frozen like kHkdfSalt (their text
 * names the app that introduced them): a seed must mint the same keys in every release.
 */
inline constexpr const char* kNodeIdentityHkdfSalt = "pp-node-identity-v1";
inline constexpr const char* kNodeIdentityMlDsaDeviceInfo = "pp-node/ml-dsa-device/v1";
inline constexpr const char* kNodeIdentityMlDsaAccountInfo = "pp-node/ml-dsa-account/v1";
inline constexpr const char* kNodeIdentityMlKemAccountInfo = "pp-node/ml-kem-account/v1";
inline constexpr const char* kNodeIdentityMlKemDeviceInfo = "pp-node/ml-kem-device/v1";

inline constexpr size_t kReplayWindowSize = 32;
inline constexpr uint32_t kMaxRetiredPskEpochs = 8;

inline constexpr size_t kMaxPskBundleBytes = 4 * 1024;
/** Quiet auto-`rotate_psk` on public `device_pair`. */
inline constexpr uint32_t kPublicPskAutoRotateMsgCount = 100;
inline constexpr int64_t kPublicPskAutoRotateIntervalMs = 7LL * 24 * 60 * 60 * 1000;

} // namespace pp::core
