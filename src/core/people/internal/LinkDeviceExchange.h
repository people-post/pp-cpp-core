#pragma once

#include "core/base/Secret.h"

#include "core/crypto/DataKeyVault.h"
#include "core/crypto/LinkHandshake.h"
#include "core/crypto/ProfileSecretsEngine.h"
#include "core/crypto/RelayId.h"
#include "core/people/IdentityStore.h"

#include "common/Error.h"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The account's side of linking a device and of a restore from the recovery phrase, which bring an account onto an
 * install the same way: from its recovery seed alone. UI, the card fetch and push re-attach stay in feature.
 */
class LinkDeviceExchange {
public:
  /**
   * The main device's sealed reply to a new device's `offer`: the account's recovery seed, intent join, an expiry
   * `ttl_ms` from now, and `relay` when given (the account's preferred relay, when it is not the deployment's). Refused
   * for an account that is not registered or has no recovery seed (one minted before recovery seeds: its keys derive
   * from nothing a link could carry).
   */
  static Roe<ByteVector> SealReply(const LocalIdentity& identity, std::span<const uint8_t> offer,
                                   std::optional<RelayAddress> relay, int64_t now_ms, int64_t ttl_ms = kLinkWindowMs);

  /**
   * Bring the account of `seed` onto this install: its signing and KEM keys and Account ID derived from the seed and
   * the seed kept; this device's own keys (PeerId, device KEM) kept; registered; `card_intent` join (a link: this
   * device appends itself to the main device's list) or fresh (a restore). The DEK is this install's own: on an empty
   * vault a fresh one, wrapped with `pin` (`CreateWithDek`); an existing vault (unlocked, the identity loaded under it)
   * keeps its DEK and PIN. `nickname` replaces this install's when not empty. An import never replaces another
   * account: an identity that holds one (imported onto it, or registered at a relay from it) refuses it with
   * Err::Auth::ProfileHoldsOtherAccount, its own error and not a wrong PIN's, and nothing is written; the same account
   * imports again. The account an identity mints at its first load is a placeholder until then, and is replaced: an account
   * that never registered has nothing at any relay and nothing with any peer, so its recovery phrase restores nothing
   * but its keys and replacing it loses no account.
   */
  static Roe<LocalIdentity> ImportAccount(IdentityStore& identity, DataKeyVault& vault, const ByteVector& seed,
                                          std::string_view card_intent, const std::string& nickname,
                                          const SecretText& pin);
  /**
   * The same through the engine: an empty vault is created by `secrets.Unlock(pin)` and fanned out, and a locked one is
   * opened by it (a wrong PIN is its Pin error, as it is); `identity` is registered with `secrets` for that (its owner
   * unregisters it before destroying it). A failed import never leaves a profile more open than it found it: one that
   * was not unlocked before (a first run's new vault included) is locked again.
   */
  static Roe<LocalIdentity> ImportAccount(IdentityStore& identity, ProfileSecretsEngine& secrets,
                                          const ByteVector& seed, std::string_view card_intent,
                                          const std::string& nickname, const SecretText& pin);
};

} // namespace pp::core
