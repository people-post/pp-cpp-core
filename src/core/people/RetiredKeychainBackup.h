#pragma once

#include "common/Error.h"
#include "core/types/SecureBlobStore.h"
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Deprecated: nothing calls the cleanup any more; it goes at a later pp-cpp-core major (kept in v8.0.0), with
 * RemoveRetiredKeychainBackup.
 *
 * The app version from which RemoveRetiredKeychainBackup is itself removed: by then every phone that had the item has
 * launched a build that deleted it. retired_keychain_backup_test fails from this version on, so the release bump that
 * reaches it removes the cleanup. The iOS Keychain store itself stays: the recovery seed's easy tier keeps it in the
 * synced keychain.
 */
inline constexpr const char kRetiredKeychainBackupRemoveAt[] = "1.2.0";

/**
 * Deprecated: removed at a later pp-cpp-core major (kept in v8.0.0); an app from kRetiredKeychainBackupRemoveAt on no
 * longer runs it.
 *
 * Delete the account backup item earlier builds left in the iOS Keychain. Restore is unsupported,
 * so nothing reads it, and it held the account's secret keys under the PIN past an uninstall. Idempotent; a
 * no-op where `keychain` is unsupported. The app runs it once messaging is up, with the OS store.
 */
Roe<void> RemoveRetiredKeychainBackup(ISecureBlobStore& keychain);

} // namespace pp::core
