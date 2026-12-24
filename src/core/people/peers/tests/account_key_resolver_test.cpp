#include "core/people/testing/InMemoryPeerCards.h"
#include "core/people/AccountKeyResolver.h"
#include "core/people/DirectoryShadowCache.h"

#include "core/directory/DirectoryCodecs.h"
#include "core/error/AppError.h"
#include "core/people/tests/TestAccount.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <memory>
#include <string>
#include <type_traits>
#include <vector>

namespace pp::core {
namespace {

/**
 * A directory that answers every account lookup with `hit`, counting the lookups — or, once
 * `reachable` is false, answers none.
 */
class OneEntryDirectory : public IPeopleDirectory {
public:
  mesh::DirectoryHit hit;
  int lookups = 0;
  bool reachable = true;

  Roe<std::vector<mesh::DirectoryHit>> SearchPeople(const std::string& /*query*/) override {
    if (!reachable) {
      return Error("Directory unreachable");
    }
    return std::vector<mesh::DirectoryHit>{hit};
  }
  Roe<mesh::DirectoryHit> LookupByAccount(const std::string& /*account_id*/) override {
    ++lookups;
    return Answer();
  }

private:
  Roe<mesh::DirectoryHit> Answer() const {
    if (!reachable) {
      return Error("Directory unreachable");
    }
    return hit;
  }
};

/** A client still in the mesh's words only: the readers take it through their deprecated constructors. */
class MeshOnlyDirectory : public mesh::IDirectoryClient {
public:
  explicit MeshOnlyDirectory(OneEntryDirectory& entries) : entries_(entries) {}
  Roe<std::vector<DirectoryHit>> SearchPeople(const std::string& query) override {
    return entries_.SearchPeople(query);
  }
  Roe<DirectoryHit> LookupByAccount(const std::string& account_id) override {
    return entries_.LookupByAccount(account_id);
  }

private:
  OneEntryDirectory& entries_;
};

/** A client in both words, as core's clients are until the next major: it takes the new constructors, unambiguously. */
class BothWordsDirectory : public mesh::IDirectoryClient, public IPeopleDirectory {
public:
  Roe<std::vector<DirectoryHit>> SearchPeople(const std::string& /*query*/) override {
    return std::vector<DirectoryHit>{};
  }
  Roe<DirectoryHit> LookupByAccount(const std::string& /*account_id*/) override { return Error("none"); }
};

static_assert(MeshOnlyDirectoryClient<MeshOnlyDirectory>);
static_assert(MeshOnlyDirectoryClient<mesh::IDirectoryClient>);
static_assert(!MeshOnlyDirectoryClient<BothWordsDirectory>);
static_assert(std::is_constructible_v<AccountKeyResolver, PeerSigningKeyStore&, PeerKemKeyStore&, PeerCards&,
                                      BothWordsDirectory&>);
static_assert(std::is_constructible_v<AccountKeyResolver, PeerSigningKeyStore&, PeerKemKeyStore&, PeerCards&,
                                      mesh::IDirectoryClient&>);
static_assert(std::is_constructible_v<DirectoryShadowCache, BothWordsDirectory&>);
static_assert(std::is_constructible_v<DirectoryShadowCache, mesh::IDirectoryClient&>);

mesh::DirectoryHit EntryFor(const test::TestAccount& account) {
  mesh::DirectoryHit hit;
  hit.account_id = account.account_id;
  hit.signing_public_key_b64 = account.TypedSigningPublicB64();
  hit.kem_public_key_b64 = account.TypedKemPublicB64();
  hit.kem_binding_b64 = account.KemBindingB64();
  return hit;
}

class AccountKeyResolverTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_account_keys_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    cards_ = std::make_unique<InMemoryPeerCards>();
    resolver_ = std::make_unique<AccountKeyResolver>(signing_, kem_, *cards_, directory_);
  }
  void TearDown() override {
    resolver_.reset();
    cards_.reset();
    std::filesystem::remove_all(dir_);
  }

  const std::string kind_ = ContactIdKindToString(mesh::ContactIdKind::Account);
  test::TestAccount alice_ = test::TestAccount::Make();
  test::TestAccount mallory_ = test::TestAccount::Make();
  std::filesystem::path dir_;
  PeerSigningKeyStore signing_;
  PeerKemKeyStore kem_;
  std::unique_ptr<InMemoryPeerCards> cards_;
  OneEntryDirectory directory_;
  std::unique_ptr<AccountKeyResolver> resolver_;
};

TEST_F(AccountKeyResolverTest, TakesTheDirectorysKeysOnceAndKeepsThemAsACard) {
  directory_.hit = EntryFor(alice_);
  auto kem = resolver_->Kem().Resolve(kind_, alice_.account_id);
  ASSERT_TRUE(kem) << kem.error().message;
  EXPECT_EQ(kem->kem_public_key_b64, alice_.TypedKemPublicB64());
  auto signing = resolver_->Signing().Resolve(kind_, alice_.account_id);
  ASSERT_TRUE(signing) << signing.error().message;
  EXPECT_EQ(signing->signing_public_key_b64, alice_.TypedSigningPublicB64());
  EXPECT_EQ(directory_.lookups, 1) << "one lookup brings both keys";

  // A later run (empty key stores) finds the kept card without the directory.
  directory_.reachable = false;
  PeerSigningKeyStore signing_after;
  PeerKemKeyStore kem_after;
  AccountKeyResolver after(signing_after, kem_after, *cards_, directory_);
  after.LoadKeptCards();
  EXPECT_TRUE(signing_after.Get(kind_, alice_.account_id).has_value());
  EXPECT_TRUE(after.Kem().Resolve(kind_, alice_.account_id));
}

TEST_F(AccountKeyResolverTest, AMeshOnlyClientStillWorksThroughTheDeprecatedConstructor) {
  directory_.hit = EntryFor(alice_);
  MeshOnlyDirectory mesh_only(directory_);
  PeerSigningKeyStore signing;
  PeerKemKeyStore kem;
  AccountKeyResolver resolver(signing, kem, *cards_, mesh_only);
  auto resolved = resolver.Kem().Resolve(kind_, alice_.account_id);
  ASSERT_TRUE(resolved) << resolved.error().message;
  EXPECT_EQ(resolved->kem_public_key_b64, alice_.TypedKemPublicB64());
  EXPECT_EQ(directory_.lookups, 1);
}

// A row whose keys need a newer app (mesh v10's `keys_update_needed`) is refused as NewerFormat, never as bad keys.
TEST_F(AccountKeyResolverTest, AnEntryWhoseKeysNeedANewerAppIsUpdateNeeded) {
  directory_.hit = EntryFor(alice_);
  directory_.hit.keys_update_needed = true;
  const auto kept = resolver_->AddDirectoryHit(directory_.hit);
  ASSERT_FALSE(kept);
  EXPECT_TRUE(AppError::IsNewerFormat(kept.error())) << kept.error().message;
  EXPECT_FALSE(cards_->Get(alice_.account_id).value().has_value()) << "nothing kept";
}

TEST_F(AccountKeyResolverTest, RefusesAnEntryWhoseKeysAreNotTheAccounts) {
  directory_.hit = EntryFor(alice_);
  directory_.hit.kem_public_key_b64 = mallory_.TypedKemPublicB64(); // a substituted KEM key
  EXPECT_FALSE(resolver_->Kem().Resolve(kind_, alice_.account_id));

  directory_.hit = EntryFor(alice_);
  directory_.hit.kem_binding_b64.reset(); // no binding at all
  EXPECT_FALSE(resolver_->Kem().Resolve(kind_, alice_.account_id));

  directory_.hit = EntryFor(mallory_); // someone else's entry under Alice's id
  directory_.hit.account_id = alice_.account_id;
  EXPECT_FALSE(resolver_->Signing().Resolve(kind_, alice_.account_id));
  EXPECT_FALSE(kem_.Get(kind_, alice_.account_id).has_value());
  EXPECT_FALSE(cards_->Get(alice_.account_id).value().has_value());
}

TEST_F(AccountKeyResolverTest, WithNoDirectoryOnlyKeptCardsAnswer) {
  directory_.reachable = false;
  EXPECT_FALSE(resolver_->Kem().Resolve(kind_, alice_.account_id));

  ASSERT_TRUE(cards_->AddKeyCard(KeyCard{.account_id = alice_.account_id,
                                         .signing_public_key_b64 = alice_.TypedSigningPublicB64(),
                                         .kem_public_key_b64 = alice_.TypedKemPublicB64(),
                                         .kem_binding_b64 = alice_.KemBindingB64()},
                                 "contact_card"));
  EXPECT_TRUE(resolver_->Kem().Resolve(kind_, alice_.account_id));
}

TEST_F(AccountKeyResolverTest, KeepsACarriedCardOnlyForTheAccountItWasCarriedFor) {
  directory_.reachable = false;
  const Object card = KeyCardToJson(alice_.Card());

  EXPECT_FALSE(resolver_->AddCarriedCard(card, 0, "group_roster", mallory_.account_id))
      << "Alice's card under Mallory's roster row";
  EXPECT_FALSE(cards_->Get(alice_.account_id).value().has_value());

  KeyCard swapped = alice_.Card();
  swapped.kem_public_key_b64 = mallory_.TypedKemPublicB64();
  EXPECT_FALSE(resolver_->AddCarriedCard(KeyCardToJson(swapped), 0, "group_roster", alice_.account_id))
      << "a KEM key Alice never bound";

  auto kept = resolver_->AddCarriedCard(card, 0, "group_roster", alice_.account_id);
  ASSERT_TRUE(kept) << kept.error().message;
  EXPECT_EQ(kept->source, "group_roster");
  EXPECT_TRUE(resolver_->Kem().Resolve(kind_, alice_.account_id));
}

// Our own account's card is our own devices' word (OwnCards: `self`, `sibling`). One carried back by a contact, a
// directory or a relay is refused, so it never relabels our record (which profile.db's steps and the device list read).
TEST_F(AccountKeyResolverTest, OurOwnCardCarriedBackByAnyoneElseIsRefused) {
  directory_.reachable = false;
  resolver_->SetOwnAccount([this]() { return alice_.account_id; });
  const Object card = KeyCardToJson(alice_.Card());
  for (const char* source : {"contact_card", "relay", "directory", "group_roster", "device", "envelope"}) {
    EXPECT_FALSE(resolver_->AddCarriedCard(card, 0, source)) << source;
  }
  EXPECT_FALSE(cards_->Get(alice_.account_id).value().has_value());
  auto ours = resolver_->AddKeyCard(alice_.Card(), "sibling");
  ASSERT_TRUE(ours) << ours.error().message;
  EXPECT_EQ(ours->source, "sibling");
  EXPECT_TRUE(resolver_->AddCarriedCard(KeyCardToJson(mallory_.Card()), 0, "contact_card")) << "anyone else's";
}

} // namespace
} // namespace pp::core
