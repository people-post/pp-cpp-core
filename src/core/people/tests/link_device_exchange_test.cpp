// Linking a device by the sealed QR handshake and restoring from the phrase: the main device seals its seed to the new
// device's one-time key; the new device opens it, derives the account from the seed, keeps its own device keys and
// makes its own DEK, and joins the list (a restore starts a fresh one).
#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"
#include "core/crypto/DataKeyVault.h"
#include "core/crypto/LinkHandshake.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/ProfileSecretsEngine.h"
#include "core/crypto/RecoverySeed.h"
#include "core/crypto/tests/RecordingDekConsumer.h"
#include "core/error/AppError.h"
#include "core/people/IdentityStore.h"
#include "core/people/ContactsStore.h"
#include "core/people/LinkDeviceCoordinator.h"
#include "core/people/internal/LinkDeviceExchange.h"
#include "core/people/LinkOffer.h"

#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <iterator>
#include <map>
#include <optional>

namespace pp::core {
namespace {

constexpr int64_t kNow = 1'700'000'000'000;

ByteVector MakeDek(const uint8_t base = 0x31) {
  ByteVector dek(kDataEncryptionKeySize);
  for (size_t i = 0; i < dek.size(); ++i) {
    dek[i] = static_cast<uint8_t>(base + i);
  }
  return dek;
}

class LinkDeviceExchangeTest : public ::testing::Test {
protected:
  void SetUp() override {
    old_dir_ =
        std::filesystem::temp_directory_path() / ("pp_link_old_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    new_dir_ =
        std::filesystem::temp_directory_path() / ("pp_link_new_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(old_dir_);
    std::filesystem::remove_all(new_dir_);
    std::filesystem::create_directories(old_dir_);
    std::filesystem::create_directories(new_dir_);
  }

  void TearDown() override {
    std::filesystem::remove_all(old_dir_);
    std::filesystem::remove_all(new_dir_);
  }

  /** The main device: a registered account whose keys derive from its recovery seed (as every new account's). */
  LocalIdentity MainDevice(IdentityStore& store) {
    EXPECT_TRUE(store.SetDek(MakeDek()));
    LocalIdentity identity = store.LoadOrCreate().value();
    identity.registered = true;
    identity.account_held = true; // registered at a relay from this profile
    identity.nickname = "alice";
    return store.Update(identity).value();
  }

  /** Every file under `dir`, by path, with its bytes. */
  static std::map<std::string, std::string> ProfileFiles(const std::filesystem::path& dir) {
    std::map<std::string, std::string> files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(dir)) {
      if (entry.is_regular_file()) {
        std::ifstream in(entry.path(), std::ios::binary);
        files[entry.path().string()] = std::string(std::istreambuf_iterator<char>(in), {});
      }
    }
    return files;
  }

  std::filesystem::path old_dir_;
  std::filesystem::path new_dir_;
};

TEST_F(LinkDeviceExchangeTest, TheSealedSeedBringsTheAccountWithThisDevicesOwnKeysAndDek) {
  IdentityStore old_store(old_dir_.string(), "old");
  const LocalIdentity main = MainDevice(old_store);
  ASSERT_FALSE(main.recovery_seed_b64.empty());

  LinkOffer offer;
  auto shown = offer.Begin(kNow);
  ASSERT_TRUE(shown) << shown.error().message;
  auto reply = LinkDeviceExchange::SealReply(main, shown->offer, std::nullopt, kNow);
  ASSERT_TRUE(reply) << reply.error().message;
  auto bundle = offer.Open(*reply, kNow + 1000);
  ASSERT_TRUE(bundle) << bundle.error().message;
  EXPECT_EQ(bundle->intent, LinkIntent::Join);
  EXPECT_EQ(bundle->expires_at_ms, kNow + kLinkWindowMs);

  IdentityStore new_store(new_dir_.string(), "new");
  DataKeyVault new_vault(DataKeyVault::VaultPathForProfile(new_dir_.string()), "new");
  auto imported =
      LinkDeviceExchange::ImportAccount(new_store, new_vault, bundle->seed, kCardIntentJoin, "", "link-pin-1234");
  ASSERT_TRUE(imported) << imported.error().message;
  EXPECT_EQ(imported->account_id, main.account_id) << "the seed alone names the account";
  EXPECT_EQ(imported->account_signing_public_key_b64, main.account_signing_public_key_b64);
  EXPECT_EQ(imported->account_signing_private_key_b64, main.account_signing_private_key_b64);
  EXPECT_EQ(imported->kem_public_key_b64, main.kem_public_key_b64);
  EXPECT_EQ(imported->kem_private_key_b64, main.kem_private_key_b64);
  EXPECT_EQ(imported->recovery_seed_b64, main.recovery_seed_b64) << "the new device can show the same phrase";
  EXPECT_NE(imported->peer_id, main.peer_id) << "a device of its own";
  EXPECT_NE(imported->device_kem_public_key_b64, main.device_kem_public_key_b64);
  EXPECT_TRUE(imported->registered);
  EXPECT_EQ(imported->card_intent, kCardIntentJoin) << "it appends itself to the main device's list";
  EXPECT_EQ(imported->nickname, "user") << "no nickname rides: the card brings the account's";

  DataKeyVault reopen(DataKeyVault::VaultPathForProfile(new_dir_.string()), "new");
  ASSERT_TRUE(reopen.Unlock("link-pin-1234"));
  EXPECT_NE(*reopen.Dek(), MakeDek()) << "its own DEK: nothing sealed under the main device's crosses";
}

TEST_F(LinkDeviceExchangeTest, ARestoreFromThePhraseIsTheSameImportOnAFreshList) {
  const ByteVector seed = GenerateRecoverySeed();
  IdentityStore store(new_dir_.string(), "new");
  DataKeyVault vault(DataKeyVault::VaultPathForProfile(new_dir_.string()), "new");
  auto restored = LinkDeviceExchange::ImportAccount(store, vault, seed, kCardIntentFresh, "alice", "pin-1234");
  ASSERT_TRUE(restored) << restored.error().message;
  const auto signing = MlDsa::GenerateKeyPairFromSeed(DeriveRecoveryKeys(seed)->account_ml_dsa_seed).value();
  EXPECT_EQ(restored->account_id, AccountIdFromMlDsaPublicKey(signing.public_key).value());
  EXPECT_EQ(restored->card_intent, kCardIntentFresh) << "the restored install signs a fresh device list";
  EXPECT_EQ(restored->nickname, "alice") << "the locker's nickname";
  EXPECT_EQ(restored->recovery_seed_b64.Reveal(), Base64Encode(seed));
}

TEST_F(LinkDeviceExchangeTest, AnExistingVaultKeepsItsDekAndThisDevicesPeerId) {
  IdentityStore old_store(old_dir_.string(), "old");
  const LocalIdentity main = MainDevice(old_store);
  const ByteVector local_dek = MakeDek(0x90);
  IdentityStore new_store(new_dir_.string(), "new");
  ASSERT_TRUE(new_store.SetDek(local_dek));
  const LocalIdentity before = new_store.LoadOrCreate().value();
  DataKeyVault new_vault(DataKeyVault::VaultPathForProfile(new_dir_.string()), "new");
  ASSERT_TRUE(new_vault.CreateWithDek("device-pin", local_dek));

  auto seed = Base64Decode(main.recovery_seed_b64.Reveal()).value();
  auto imported = LinkDeviceExchange::ImportAccount(new_store, new_vault, seed, kCardIntentJoin, "", "ignored");
  ASSERT_TRUE(imported) << imported.error().message;
  EXPECT_EQ(imported->account_id, main.account_id);
  EXPECT_EQ(imported->peer_id, before.peer_id);
  DataKeyVault reopen(DataKeyVault::VaultPathForProfile(new_dir_.string()), "new");
  ASSERT_TRUE(reopen.Unlock("device-pin")) << "the vault's PIN stays";
  EXPECT_EQ(*reopen.Dek(), local_dek) << "and its DEK";
}

// Through the engine (no vault call beside it): an empty vault comes from its Unlock under the PIN chosen here, and
// the engine ends unlocked with the new DEK at every registered store.
TEST_F(LinkDeviceExchangeTest, ThroughTheEngineAnEmptyVaultIsCreatedAndUnlocked) {
  const ByteVector seed = GenerateRecoverySeed();
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(new_dir_.string()));
  IdentityStore store(new_dir_.string(), "new"); // not registered yet: the import registers it
  auto restored = LinkDeviceCoordinator::ImportAccount(store, secrets, seed, kCardIntentFresh, "alice", "pin-1234");
  ASSERT_TRUE(restored) << restored.error().message;
  EXPECT_TRUE(secrets.IsUnlocked());
  const auto signing = MlDsa::GenerateKeyPairFromSeed(DeriveRecoveryKeys(seed)->account_ml_dsa_seed).value();
  EXPECT_EQ(restored->account_id, AccountIdFromMlDsaPublicKey(signing.public_key).value());
  EXPECT_TRUE(secrets.VerifyPin("pin-1234"));
  secrets.Lock();
  EXPECT_FALSE(store.Get()) << "registered: the Lock reached the identity's copy of the key";
  secrets.UnregisterDekConsumer(&store);
  secrets.Shutdown();
}

// A first run whose fan-out a store refused leaves the new vault locked under the PIN chosen there: the retry opens it
// with that PIN and the import completes.
TEST_F(LinkDeviceExchangeTest, ThroughTheEngineARefusedFirstRunCompletesWithItsPin) {
  const ByteVector seed = GenerateRecoverySeed();
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(new_dir_.string()));
  RecordingDekConsumer other;
  other.refuse_sets = 1;
  secrets.RegisterDekConsumer(&other);
  IdentityStore store(new_dir_.string(), "new");
  auto refused = LinkDeviceCoordinator::ImportAccount(store, secrets, seed, kCardIntentFresh, "alice", "pin-1234");
  ASSERT_FALSE(refused);
  ASSERT_TRUE(secrets.HasVault()) << "the vault stays";
  ASSERT_FALSE(secrets.IsUnlocked());

  auto restored = LinkDeviceCoordinator::ImportAccount(store, secrets, seed, kCardIntentFresh, "alice", "pin-1234");
  ASSERT_TRUE(restored) << restored.error().message;
  EXPECT_TRUE(secrets.IsUnlocked());
  EXPECT_TRUE(other.HasDek());
  const auto signing = MlDsa::GenerateKeyPairFromSeed(DeriveRecoveryKeys(seed)->account_ml_dsa_seed).value();
  EXPECT_EQ(restored->account_id, AccountIdFromMlDsaPublicKey(signing.public_key).value());
  secrets.UnregisterDekConsumer(&store);
  secrets.UnregisterDekConsumer(&other);
  secrets.Shutdown();
}

// A first run whose identity cannot be saved: the new vault is locked again, not left open with no account on it, and
// the retry takes the road of a refused first run. A failed import never leaves a profile more open than it found it.
TEST_F(LinkDeviceExchangeTest, ThroughTheEngineAFirstRunWhoseSaveFailedEndsLocked) {
  namespace fs = std::filesystem;
  const fs::path identity_dir = old_dir_ / "identity";
  fs::create_directories(identity_dir);
  fs::permissions(identity_dir, fs::perms::owner_read | fs::perms::owner_exec, fs::perm_options::replace);
  if (std::ofstream(identity_dir / "probe")) { // a user the mode does not stop (root), or a system without it
    fs::permissions(identity_dir, fs::perms::owner_all, fs::perm_options::replace);
    GTEST_SKIP() << "a read-only directory does not stop writes here";
  }
  const ByteVector seed = GenerateRecoverySeed();
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(new_dir_.string()));
  IdentityStore store(identity_dir.string(), "new");
  auto failed = LinkDeviceCoordinator::ImportAccount(store, secrets, seed, kCardIntentFresh, "alice", "pin-1234");
  fs::permissions(identity_dir, fs::perms::owner_all, fs::perm_options::replace);
  ASSERT_FALSE(failed);
  EXPECT_TRUE(secrets.HasVault()) << "the vault stays";
  EXPECT_FALSE(secrets.IsUnlocked()) << "locked again: it was not unlocked before";

  auto restored = LinkDeviceCoordinator::ImportAccount(store, secrets, seed, kCardIntentFresh, "alice", "pin-1234");
  ASSERT_TRUE(restored) << restored.error().message;
  EXPECT_TRUE(secrets.IsUnlocked());
  secrets.UnregisterDekConsumer(&store);
  secrets.Shutdown();
}

// The retry's PIN is not the one the failed first run chose: the vault's Pin error, and the profile stays locked.
TEST_F(LinkDeviceExchangeTest, ThroughTheEngineALockedVaultWithAnotherPinStaysLocked) {
  const ByteVector seed = GenerateRecoverySeed();
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(new_dir_.string()));
  ASSERT_TRUE(secrets.Unlock("device-pin"));
  secrets.Lock();
  IdentityStore store(new_dir_.string(), "new");
  auto imported = LinkDeviceCoordinator::ImportAccount(store, secrets, seed, kCardIntentJoin, "", "another-pin");
  ASSERT_FALSE(imported);
  EXPECT_EQ(AppError::CategoryOf(imported.error()), ErrorCategory::Pin);
  EXPECT_FALSE(secrets.IsUnlocked());
  secrets.UnregisterDekConsumer(&store);
  secrets.Shutdown();
}

// An import never replaces another account: a profile that holds one (registered) refuses it with its own error, on a
// locked profile and an unlocked one, and every file of the profile (the identity, the vault, the contacts) is byte for
// byte what it was. The same account imports again.
TEST_F(LinkDeviceExchangeTest, ThroughTheEngineAProfileWithAnotherAccountRefusesIt) {
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(new_dir_.string()));
  IdentityStore store(new_dir_.string(), "new");
  secrets.RegisterDekConsumer(&store);
  ASSERT_TRUE(secrets.Unlock("device-pin"));
  LocalIdentity minted = store.LoadOrCreate().value();
  minted.registered = true;
  minted.account_held = true; // registered at a relay from this profile
  const LocalIdentity own = store.Update(minted).value();
  ContactsStore contacts(new_dir_.string());
  Contact bob;
  bob.id = "contact-bob";
  bob.display_name = "Bob";
  bob.ids = {{ContactIdKind::Account, "account:bob", true}};
  ASSERT_TRUE(contacts.Upsert(bob));
  secrets.Lock();
  const auto before = ProfileFiles(new_dir_);
  ASSERT_FALSE(before.empty());

  const ByteVector other_seed = GenerateRecoverySeed();
  auto locked = LinkDeviceCoordinator::ImportAccount(store, secrets, other_seed, kCardIntentFresh, "eve", "device-pin");
  ASSERT_FALSE(locked);
  EXPECT_EQ(AppError::CategoryOf(locked.error()), ErrorCategory::Auth);
  EXPECT_EQ(locked.error().code, static_cast<int32_t>(Err::Auth::ProfileHoldsOtherAccount));
  EXPECT_FALSE(secrets.IsUnlocked()) << "locked again, as it was";
  EXPECT_EQ(ProfileFiles(new_dir_), before) << "nothing half-adopted";

  ASSERT_TRUE(secrets.Unlock("device-pin"));
  auto unlocked = LinkDeviceCoordinator::ImportAccount(store, secrets, other_seed, kCardIntentFresh, "eve", "");
  ASSERT_FALSE(unlocked);
  EXPECT_EQ(unlocked.error().code, static_cast<int32_t>(Err::Auth::ProfileHoldsOtherAccount));
  EXPECT_TRUE(secrets.IsUnlocked()) << "it was unlocked before";
  EXPECT_EQ(ProfileFiles(new_dir_), before);
  EXPECT_EQ(store.Get()->account_id, own.account_id);

  secrets.Lock();
  const auto own_seed = Base64Decode(own.recovery_seed_b64.Reveal()).value();
  auto again = LinkDeviceCoordinator::ImportAccount(store, secrets, own_seed, kCardIntentJoin, "", "device-pin");
  ASSERT_TRUE(again) << again.error().message;
  EXPECT_EQ(again->account_id, own.account_id);
  EXPECT_EQ(again->peer_id, own.peer_id);
  secrets.UnregisterDekConsumer(&store);
  secrets.Shutdown();
}

// An account that came by an import is held from then on: a first registration answered with failure (which clears
// `registered`) does not make it a placeholder, and another account's import is refused.
TEST_F(LinkDeviceExchangeTest, AnImportedAccountIsHeldThoughItsFirstRegistrationFailed) {
  const ByteVector seed_a = GenerateRecoverySeed();
  ProfileSecretsEngine secrets;
  ASSERT_TRUE(secrets.Initialize(new_dir_.string()));
  IdentityStore store(new_dir_.string(), "new");
  auto imported = LinkDeviceCoordinator::ImportAccount(store, secrets, seed_a, kCardIntentFresh, "alice", "pin-1234");
  ASSERT_TRUE(imported) << imported.error().message;
  EXPECT_TRUE(imported->account_held);
  ASSERT_TRUE(store.Modify([](LocalIdentity& identity) {
    identity.registered = false; // as a failed registration answer leaves it
    return true;
  }));

  auto other =
      LinkDeviceCoordinator::ImportAccount(store, secrets, GenerateRecoverySeed(), kCardIntentFresh, "eve", "");
  ASSERT_FALSE(other);
  EXPECT_EQ(other.error().code, static_cast<int32_t>(Err::Auth::ProfileHoldsOtherAccount));
  EXPECT_EQ(store.Get()->account_id, imported->account_id);
  secrets.UnregisterDekConsumer(&store);
  secrets.Shutdown();
}

// The vault overload shares the rule.
TEST_F(LinkDeviceExchangeTest, OnTheVaultAProfileWithAnotherAccountRefusesIt) {
  const ByteVector local_dek = MakeDek(0x90);
  IdentityStore store(new_dir_.string(), "new");
  ASSERT_TRUE(store.SetDek(local_dek));
  const LocalIdentity own = MainDevice(store);
  DataKeyVault vault(DataKeyVault::VaultPathForProfile(new_dir_.string()), "new");
  ASSERT_TRUE(vault.CreateWithDek("device-pin", local_dek));
  const auto before = ProfileFiles(new_dir_);

  auto imported =
      LinkDeviceExchange::ImportAccount(store, vault, GenerateRecoverySeed(), kCardIntentFresh, "eve", "device-pin");
  ASSERT_FALSE(imported);
  EXPECT_EQ(imported.error().code, static_cast<int32_t>(Err::Auth::ProfileHoldsOtherAccount));
  EXPECT_EQ(ProfileFiles(new_dir_), before);
  EXPECT_EQ(store.Get()->account_id, own.account_id);
}

TEST_F(LinkDeviceExchangeTest, OnlyARegisteredAccountWithItsSeedSealsAReply) {
  IdentityStore old_store(old_dir_.string(), "old");
  const LocalIdentity main = MainDevice(old_store);
  LinkOffer offer;
  const ByteVector bytes = offer.Begin(kNow).value().offer;

  LocalIdentity unregistered = main;
  unregistered.registered = false;
  EXPECT_FALSE(LinkDeviceExchange::SealReply(unregistered, bytes, std::nullopt, kNow));

  LocalIdentity no_seed = main;
  no_seed.recovery_seed_b64 = SecretText();
  auto refused = LinkDeviceExchange::SealReply(no_seed, bytes, std::nullopt, kNow);
  ASSERT_FALSE(refused) << "an account minted before recovery seeds has nothing a link could carry";
  EXPECT_NE(refused.error().message.find("recovery phrase"), std::string::npos);

  LocalIdentity other_seed = main;
  other_seed.recovery_seed_b64 = Base64Encode(GenerateRecoverySeed());
  EXPECT_FALSE(LinkDeviceExchange::SealReply(other_seed, bytes, std::nullopt, kNow))
      << "a seed that derives another account would link the new device to it";
}

TEST(LinkOfferTest, TheOneTimeKeyIsGoneOnceForgottenOrItsWindowPassed) {
  LinkOffer offer;
  int64_t mono = 1'000;
  offer.SetMonotonicClockForTest([&mono] { return mono; });
  const auto first = offer.Begin(kNow).value();
  EXPECT_EQ(first.code, LinkConfirmationCode(first.offer));
  EXPECT_EQ(FindLinkPayload(kLinkOfferTextPrefix, first.text), first.offer);
  EXPECT_EQ(first.expires_at_ms, kNow + kLinkWindowMs);
  mono += 1;
  ASSERT_TRUE(offer.Current());

  LinkBundle bundle;
  bundle.seed = GenerateRecoverySeed();
  bundle.expires_at_ms = kNow + kLinkWindowMs;
  const ByteVector reply = SealLinkReply(first.offer, bundle).value();

  // A newer offer replaces the first: a reply to the first no longer opens.
  mono += 1;
  const auto second = offer.Begin(kNow + 2).value();
  EXPECT_NE(second.offer, first.offer);
  mono += 1;
  auto stale = offer.Open(reply, kNow + 3);
  ASSERT_FALSE(stale);
  EXPECT_TRUE(IsLinkError(stale.error(), LinkError::NotForThisDevice));
  EXPECT_TRUE(offer.Current()) << "a reply that does not open keeps the key for the right one";

  const ByteVector right = SealLinkReply(second.offer, bundle).value();
  mono += kLinkWindowMs - 1;
  EXPECT_FALSE(offer.Open(right, kNow + 3)) << "15 minutes after the second offer";
  EXPECT_FALSE(offer.Current()) << "the key was wiped then";
  auto gone = offer.Open(right, kNow + 4);
  ASSERT_FALSE(gone);
  EXPECT_TRUE(IsLinkError(gone.error(), LinkError::Expired));

  const auto third = offer.Begin(kNow + 5).value();
  offer.Forget();
  EXPECT_FALSE(offer.Current());
  EXPECT_FALSE(offer.Open(SealLinkReply(third.offer, bundle).value(), kNow + 6));
}

// The 15 minutes run on the monotonic clock: setting the wall clock neither ends the window nor stretches it.
TEST(LinkOfferTest, TheWindowDoesNotMoveWithTheWallClock) {
  LinkOffer offer;
  int64_t mono = 1'000;
  offer.SetMonotonicClockForTest([&mono] { return mono; });
  constexpr int64_t kDay = 24LL * 60 * 60 * 1000;
  const auto shown = offer.Begin(kNow).value();
  LinkBundle bundle;
  bundle.seed = GenerateRecoverySeed();
  bundle.expires_at_ms = kNow + kDay + kLinkWindowMs; // the main device's clock is a day ahead too

  mono += 1'000;
  ASSERT_TRUE(offer.Open(SealLinkReply(shown.offer, bundle).value(), kNow + kDay))
      << "a day forward on the wall clock, a second on this one: the key is still here";
  ASSERT_TRUE(offer.Current());

  mono += kLinkWindowMs;
  EXPECT_FALSE(offer.Current()) << "15 minutes later, though the wall clock was set back meanwhile";
  auto gone = offer.Open(SealLinkReply(shown.offer, bundle).value(), kNow - kDay);
  ASSERT_FALSE(gone);
  EXPECT_TRUE(IsLinkError(gone.error(), LinkError::Expired));
}

} // namespace
} // namespace pp::core
