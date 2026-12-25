#include "core/people/internal/LinkDeviceExchange.h"

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/HybridKem.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/RecoverySeed.h"
#include "core/error/AppError.h"

#include "crypto/Secret.h"

#include <optional>
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

/** The account keys a seed derives, as the identity keeps them (base64). */
struct SeedAccount {
  std::string account_id;
  std::string signing_public_b64;
  SecretText signing_secret_b64;
  std::string kem_public_b64;
  SecretText kem_secret_b64;
};

Roe<SeedAccount> AccountFromSeed(const ByteVector& seed) {
  auto keys = DeriveRecoveryKeys(seed);
  if (!keys) {
    return keys.error();
  }
  auto signing = MlDsa::GenerateKeyPairFromSeed(keys->account_ml_dsa_seed);
  if (!signing) {
    return signing.error();
  }
  auto kem = HybridKem::GenerateKeyPairFromSeed(keys->account_ml_kem_coins);
  if (!kem) {
    return kem.error();
  }
  auto account_id = AccountIdFromMlDsaPublicKey(signing->public_key);
  if (!account_id) {
    return account_id.error();
  }
  SeedAccount account{.account_id = std::move(*account_id),
                      .signing_public_b64 = Base64Encode(signing->public_key),
                      .signing_secret_b64 = Base64Encode(signing->secret_key),
                      .kem_public_b64 = Base64Encode(kem->public_key),
                      .kem_secret_b64 = Base64Encode(kem->private_key)};
  pp::crypto::WipeWhole(signing->secret_key);
  pp::crypto::WipeWhole(kem->private_key);
  return account;
}

/** The identity to bring the account onto: the one loaded under the vault there is, or a new one under a fresh DEK. */
Roe<LocalIdentity> IdentityUnderOwnDek(IdentityStore& identity, DataKeyVault& vault, const SecretText& pin) {
  if (vault.Exists()) {
    if (!vault.IsUnlocked()) {
      return Error("Unlock this profile first");
    }
    return identity.Get(); // its DEK stays: nothing another device sealed comes here
  }
  // Each side gets its own copy and wipes it, taken or refused.
  const auto dek = pp::crypto::SecretArray<kDataEncryptionKeySize>::Random();
  const auto plain = [&dek] { return ByteVector(dek.View().begin(), dek.View().end()); };
  auto created = vault.CreateWithDek(pin.Reveal(), plain());
  auto set = created ? identity.SetDek(plain()) : Roe<void>(created.error());
  if (!set) {
    return set.error();
  }
  return identity.LoadOrCreate();
}

/**
 * The same through the engine: a first run's vault comes from its Unlock, which fans the new DEK out, and a locked one
 * is opened by its Unlock with `pin` (a first run whose fan-out was refused left it so: the retry takes the same PIN).
 * The identity gets the key only as a registered consumer (a consumer holds it only while registered): it is
 * registered here, as hosts do anyway (twice is once), and its owner unregisters it before destroying it.
 */
Roe<LocalIdentity> IdentityUnderOwnDek(IdentityStore& identity, ProfileSecretsEngine& secrets, const SecretText& pin) {
  if (secrets.IsUnlocked()) {
    return identity.Get(); // its DEK stays: nothing another device sealed comes here
  }
  secrets.RegisterDekConsumer(&identity);
  if (auto unlocked = secrets.Unlock(pin); !unlocked) {
    return unlocked.error();
  }
  return identity.Get();
}

/**
 * Whether `loaded` holds an account other than `account`: one registered at a relay, now or before. Every identity
 * mints an account at its first load; one that never registered is this install's placeholder, and the import takes
 * its place. An account that never registered has nothing at any relay and nothing with any peer, so its recovery
 * phrase restores nothing but its keys and replacing it loses no account.
 */
bool HoldsOtherAccount(const LocalIdentity& loaded, const SeedAccount& account) {
  const bool registered_once = loaded.registered || !loaded.registration_id.empty() ||
                               !loaded.registered_backend_url.empty() || loaded.registered_card_issued_at > 0;
  return registered_once && loaded.account_id != account.account_id;
}

/**
 * The seed's account onto `loaded`: this device's own keys stay (its PeerId and device KEM). Refused, with nothing
 * written, when `loaded` holds another account.
 */
Roe<LocalIdentity> AdoptAccount(IdentityStore& identity, const LocalIdentity& loaded, const SeedAccount& account,
                                const ByteVector& seed, const std::string_view card_intent,
                                const std::string& nickname) {
  if (HoldsOtherAccount(loaded, account)) {
    return AppError::Auth(Err::Auth::ProfileHoldsOtherAccount, "This profile holds another account");
  }
  LocalIdentity next = loaded;
  next.account_id = account.account_id;
  next.account_signing_public_key_b64 = account.signing_public_b64;
  next.account_signing_private_key_b64 = account.signing_secret_b64;
  next.kem_public_key_b64 = account.kem_public_b64;
  next.kem_private_key_b64 = account.kem_secret_b64;
  next.recovery_seed_b64 = Base64Encode(seed);
  if (!nickname.empty()) {
    next.nickname = nickname;
  }
  next.registered = true;
  next.card_intent = std::string(card_intent);
  return identity.Update(next);
}

} // namespace

Roe<ByteVector> LinkDeviceExchange::SealReply(const LocalIdentity& identity, const std::span<const uint8_t> offer,
                                              std::optional<RelayAddress> relay, const int64_t now_ms,
                                              const int64_t ttl_ms) {
  if (identity.account_id.empty() || identity.account_signing_public_key_b64.empty()) {
    return Error("Local account identity unavailable");
  }
  if (!identity.registered) {
    return Error("Local account not registered on the relay");
  }
  if (identity.recovery_seed_b64.empty()) {
    return Error("This account has no recovery phrase, so it cannot link a device");
  }
  if (now_ms <= 0 || ttl_ms <= 0) {
    return Error("Invalid link lifetime");
  }
  LinkBundle bundle;
  auto seed = Base64Decode(identity.recovery_seed_b64.Reveal());
  if (!seed) {
    return seed.error();
  }
  bundle.seed = std::move(*seed);
  // The seed must be this account's: a seed that derives other keys would link the new device to another account.
  auto derived = AccountFromSeed(bundle.seed);
  if (!derived) {
    return derived.error();
  }
  if (derived->account_id != identity.account_id) {
    return Error("This account's recovery seed does not derive its keys");
  }
  bundle.intent = LinkIntent::Join;
  bundle.expires_at_ms = now_ms + ttl_ms;
  bundle.relay = std::move(relay);
  return SealLinkReply(offer, bundle);
}

Roe<LocalIdentity> LinkDeviceExchange::ImportAccount(IdentityStore& identity, DataKeyVault& vault,
                                                     const ByteVector& seed, const std::string_view card_intent,
                                                     const std::string& nickname, const SecretText& pin) {
  if (card_intent != kCardIntentJoin && card_intent != kCardIntentFresh) {
    return Error("Unknown card intent");
  }
  auto account = AccountFromSeed(seed);
  if (!account) {
    return account.error();
  }
  auto loaded = IdentityUnderOwnDek(identity, vault, pin);
  if (!loaded) {
    return loaded.error();
  }
  return AdoptAccount(identity, *loaded, *account, seed, card_intent, nickname);
}

Roe<LocalIdentity> LinkDeviceExchange::ImportAccount(IdentityStore& identity, ProfileSecretsEngine& secrets,
                                                     const ByteVector& seed, const std::string_view card_intent,
                                                     const std::string& nickname, const SecretText& pin) {
  if (card_intent != kCardIntentJoin && card_intent != kCardIntentFresh) {
    return Error("Unknown card intent");
  }
  auto account = AccountFromSeed(seed);
  if (!account) {
    return account.error();
  }
  const bool was_unlocked = secrets.IsUnlocked();
  auto loaded = IdentityUnderOwnDek(identity, secrets, pin);
  auto adopted = loaded ? AdoptAccount(identity, *loaded, *account, seed, card_intent, nickname)
                        : Roe<LocalIdentity>(loaded.error());
  if (!adopted && !was_unlocked) {
    secrets.Lock(); // a failed import never leaves a profile more open than it found it
  }
  return adopted;
}

} // namespace pp::core
