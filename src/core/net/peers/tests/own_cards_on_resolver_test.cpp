#include "core/net/AccountKeyResolver.h"
#include "core/net/SwitchableDirectoryClient.h"
#include "core/people/OwnCards.h"
#include "core/people/testing/InMemoryPeerCards.h"

#include "core/crypto/CryptoConstants.h"
#include "core/crypto/CryptoUtil.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <memory>
#include <string>

namespace pp::core {
namespace {

constexpr int64_t kNow = 1'761'235'200'000;

// OwnCards on the client's keeper, built the way an app's session builds them: the resolver on the profile's
// switchable directory (none configured here), OwnCards on the resolver.
TEST(OwnCardsOnResolver, OurCardIsKeptAndItsKeysResolveAtOnce) {
  const auto dir = std::filesystem::temp_directory_path() / "pp_own_cards_on_resolver";
  std::filesystem::remove_all(dir);
  std::filesystem::create_directories(dir);
  {
    EnsureSodiumInit();
    IdentityStore identity(dir.string(), "phone");
    ASSERT_TRUE(identity.SetDek(ByteVector(kDataEncryptionKeySize, 7)));
    ASSERT_TRUE(identity.LoadOrCreate());
    InMemoryPeerCardStore rows;
    PeerCards cards(rows);
    PeerSigningKeyStore signing_keys;
    PeerKemKeyStore kem_keys;
    SwitchableDirectoryClient directory;
    auto account_keys = std::make_unique<AccountKeyResolver>(signing_keys, kem_keys, cards, directory);
    OwnCards own(identity, *account_keys);

    auto card = own.Card(kNow);
    ASSERT_TRUE(card) << card.error().message;
    const std::string& account_id = card->keys.account_id;
    EXPECT_TRUE(account_keys->Kept(account_id).value().has_value()) << "kept through the keeper";
    auto resolved = account_keys->Signing().Resolve("account", account_id);
    ASSERT_TRUE(resolved) << resolved.error().message;
    EXPECT_EQ(resolved->signing_public_key_b64, card->keys.signing_public_key_b64) << "its keys are in the stores";
  }
  std::filesystem::remove_all(dir);
}

} // namespace
} // namespace pp::core
