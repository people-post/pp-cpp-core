#pragma once

#include "core/base/Secret.h"

#include "core/crypto/DataKeyVault.h"
#include "core/crypto/ProfileSecretsEngine.h"
#include "core/people/IdentityStore.h"
#include "core/people/internal/LinkDeviceExchange.h"

#include "common/Error.h"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/** Linking a device and restoring from the phrase over the profile's identity and vault. */
class LinkDeviceCoordinator {
public:
  /** The main device's sealed reply to `offer` (LinkDeviceExchange::SealReply over the loaded identity). */
  static Roe<ByteVector> SealReply(IdentityStore& identity, std::span<const uint8_t> offer,
                                   std::optional<RelayAddress> relay, int64_t now_ms, int64_t ttl_ms = kLinkWindowMs);

  /**
   * The account of `seed` onto this install (LinkDeviceExchange::ImportAccount) through the engine, then the DEK to
   * every store. An existing vault keeps its DEK: a locked one is unlocked with `pin` (a wrong PIN is its Pin error).
   * With no vault, one is created under `pin`. A failed import never leaves a profile more open than it found it: one
   * that was not unlocked before is locked again. Either way `identity` is registered with `secrets` as a DEK consumer
   * (twice is once): its owner unregisters it before destroying it. An import never replaces another account: a profile
   * that holds one (imported onto it, or registered at a relay from it) refuses with
   * Err::Auth::ProfileHoldsOtherAccount, its own error and not a wrong PIN's, and nothing is written. An account that
   * never registered has nothing at any relay and nothing with any peer, so its recovery phrase restores nothing but
   * its keys and replacing it loses no account.
   */
  static Roe<LocalIdentity> ImportAccount(IdentityStore& identity, ProfileSecretsEngine& secrets,
                                          const ByteVector& seed, std::string_view card_intent,
                                          const std::string& nickname, const SecretText& pin);
  /**
   * Deprecated: the same on the vault itself, outside the engine's lock (`secrets` may be null in tests), with the same
   * refusal for another account; a locked vault is refused. Use the overload above; kept until the callers have moved.
   */
  static Roe<LocalIdentity> ImportAccount(IdentityStore& identity, DataKeyVault& vault, ProfileSecretsEngine* secrets,
                                          const ByteVector& seed, std::string_view card_intent,
                                          const std::string& nickname, const SecretText& pin);
};

} // namespace pp::core
