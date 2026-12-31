#include "core/people/PeerAccountBook.h"
#include "core/people/ContactsStore.h"

#include "core/people/ContactIdentity.h"

#include <filesystem>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {
namespace {

class PeerAccountBookTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_core_peer_account_book_" + std::to_string(::testing::UnitTest::GetInstance()->random_seed()) + "_" +
            std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    contacts_ = std::make_unique<ContactsStore>(dir_.string());
    book_ = std::make_unique<PeerAccountBook>(*contacts_);
  }
  void TearDown() override {
    book_.reset();
    contacts_.reset();
    std::filesystem::remove_all(dir_);
  }
  void AddContact(const std::string& id, const std::string& account, const std::string& peer_id = {}) {
    Contact contact;
    contact.id = id;
    contact.display_name = id;
    contact.ids = {{ContactIdKind::Account, account, true}};
    if (!peer_id.empty()) {
      contact.ids.push_back({ContactIdKind::PeerId, peer_id, false});
    }
    ASSERT_TRUE(contacts_->Upsert(contact));
  }
  std::string PeerIdOf(const std::string& account) {
    auto peer = book_->PeerIdForAccount(account);
    return peer && peer->has_value() ? **peer : std::string{};
  }
  std::string AccountOf(const std::string& peer_id) {
    auto account = book_->AccountForPeerId(peer_id, {});
    return account && account->has_value() ? **account : std::string{};
  }
  void LearnOthers(const std::size_t count, const std::string& name) {
    for (std::size_t i = 0; i < count; ++i) {
      ASSERT_TRUE(book_->Learn("account:" + name + std::to_string(i), "12D3" + name + std::to_string(i)));
    }
  }

  std::filesystem::path dir_;
  std::unique_ptr<ContactsStore> contacts_;
  std::unique_ptr<PeerAccountBook> book_;
};

TEST_F(PeerAccountBookTest, LearnedPeerIdResolvesBothWaysWithoutAContact) {
  EXPECT_FALSE(book_->Learn("peer:not-an-account", "12D3peer"));
  EXPECT_FALSE(book_->Learn("account:bob", ""));
  ASSERT_TRUE(book_->Learn("account:bob", "12D3bob"));

  auto peer = book_->PeerIdForAccount("account:bob");
  ASSERT_TRUE(peer);
  EXPECT_EQ(*peer, std::optional<std::string>{"12D3bob"});
  auto account = book_->AccountForPeerId("12D3bob", {});
  ASSERT_TRUE(account);
  EXPECT_EQ(*account, std::optional<std::string>{"account:bob"});
}

TEST_F(PeerAccountBookTest, LearningLeavesTheContactAsItIs) {
  AddContact("contact-carol", "account:carol", "12D3carol-saved");
  ASSERT_TRUE(book_->Learn("account:carol", "12D3carol-learned"));
  auto contact = contacts_->FindByIdentity("account:carol", ContactIdKind::Account);
  ASSERT_TRUE(contact && contact->has_value());
  EXPECT_EQ(PeerIdsFromContact(**contact), std::vector<std::string>{"12D3carol-saved"});

  // The book answers what it learned; a fresh book (restart) has only the contact.
  EXPECT_EQ(PeerIdOf("account:carol"), "12D3carol-learned");
  PeerAccountBook fresh(*contacts_);
  auto peer = fresh.PeerIdForAccount("account:carol");
  ASSERT_TRUE(peer);
  EXPECT_EQ(*peer, std::optional<std::string>{"12D3carol-saved"});
}

TEST_F(PeerAccountBookTest, TheLastPeerIdLearnedAnswersAndTheOldestBeyondFiveGoes) {
  for (int i = 0; i <= static_cast<int>(PeerAccountBook::kMaxPeerIdsPerAccount); ++i) {
    ASSERT_TRUE(book_->Learn("account:erin", "12D3erin" + std::to_string(i)));
    EXPECT_EQ(PeerIdOf("account:erin"), "12D3erin" + std::to_string(i));
  }
  // Six learned: the first went both ways, the second is still kept.
  EXPECT_EQ(AccountOf("12D3erin0"), "");
  EXPECT_EQ(AccountOf("12D3erin1"), "account:erin");

  // Learning a kept one again makes it the newest, and the oldest then is the next to go.
  ASSERT_TRUE(book_->Learn("account:erin", "12D3erin1"));
  EXPECT_EQ(PeerIdOf("account:erin"), "12D3erin1");
  ASSERT_TRUE(book_->Learn("account:erin", "12D3erin6"));
  EXPECT_EQ(AccountOf("12D3erin1"), "account:erin");
  EXPECT_EQ(AccountOf("12D3erin2"), "");
}

TEST_F(PeerAccountBookTest, APeerIdLearnedForAnotherAccountLeavesTheFirst) {
  ASSERT_TRUE(book_->Learn("account:fay", "12D3shared"));
  ASSERT_TRUE(book_->Learn("account:gus", "12D3gus"));
  ASSERT_TRUE(book_->Learn("account:gus", "12D3shared"));
  EXPECT_EQ(AccountOf("12D3shared"), "account:gus");
  EXPECT_EQ(PeerIdOf("account:fay"), "");
  EXPECT_EQ(PeerIdOf("account:gus"), "12D3shared");
}

TEST_F(PeerAccountBookTest, WithoutAPredicateTheLeastRecentlyLearnedAccountGoes) {
  AddContact("contact-ida", "account:ida", "12D3ida-saved");
  ASSERT_TRUE(book_->Learn("account:hal", "12D3hal"));
  ASSERT_TRUE(book_->Learn("account:ida", "12D3ida"));
  LearnOthers(PeerAccountBook::kMaxAccounts - 2, "first");
  // Learning hal again makes ida the least recently learned.
  ASSERT_TRUE(book_->Learn("account:hal", "12D3hal"));
  LearnOthers(1, "second");

  EXPECT_EQ(AccountOf("12D3ida"), "");
  EXPECT_EQ(PeerIdOf("account:ida"), "12D3ida-saved");
  EXPECT_EQ(PeerIdOf("account:hal"), "12D3hal");
  EXPECT_EQ(PeerIdOf("account:first0"), "12D3first0");
  EXPECT_EQ(PeerIdOf("account:second0"), "12D3second0");
}

TEST_F(PeerAccountBookTest, AnAccountInUseStaysWhenTheBookIsFull) {
  std::vector<std::string> asked;
  book_->SetInUse([&asked](const std::string& account) {
    asked.push_back(account);
    return account == "account:jo";
  });
  ASSERT_TRUE(book_->Learn("account:jo", "12D3jo"));
  LearnOthers(PeerAccountBook::kMaxAccounts - 1, "other");
  EXPECT_TRUE(asked.empty());

  LearnOthers(1, "late");
  // Asked from the least recently learned on, until one is not in use.
  EXPECT_EQ(asked, (std::vector<std::string>{"account:jo", "account:other0"}));
  EXPECT_EQ(PeerIdOf("account:jo"), "12D3jo");
  EXPECT_EQ(AccountOf("12D3jo"), "account:jo");
  EXPECT_EQ(PeerIdOf("account:other0"), "");
  EXPECT_EQ(AccountOf("12D3other0"), "");
  EXPECT_EQ(PeerIdOf("account:other1"), "12D3other1");
  EXPECT_EQ(PeerIdOf("account:late0"), "12D3late0");
}

TEST_F(PeerAccountBookTest, ANewAccountLearnsWhenEveryOtherAccountIsInUse) {
  // Every account a call reads is in use; the new one is not yet when it is learned.
  bool calls_up = true;
  book_->SetInUse([&calls_up](const std::string& account) { return calls_up && account.starts_with("account:call"); });
  LearnOthers(PeerAccountBook::kMaxAccounts, "call");
  ASSERT_TRUE(book_->Learn("account:kim", "12D3kim"));
  EXPECT_EQ(PeerIdOf("account:kim"), "12D3kim");
  EXPECT_EQ(AccountOf("12D3kim"), "account:kim");
  EXPECT_EQ(PeerIdOf("account:call0"), "12D3call0");

  // Once they are not in use, the next learn brings the book back to its bound, least recently learned first.
  calls_up = false;
  ASSERT_TRUE(book_->Learn("account:lee", "12D3lee"));
  EXPECT_EQ(PeerIdOf("account:call0"), "");
  EXPECT_EQ(PeerIdOf("account:call1"), "");
  EXPECT_EQ(PeerIdOf("account:call2"), "12D3call2");
  EXPECT_EQ(PeerIdOf("account:kim"), "12D3kim");
  EXPECT_EQ(PeerIdOf("account:lee"), "12D3lee");
}

TEST_F(PeerAccountBookTest, ContactsAnswerForUnlearnedPeers) {
  AddContact("contact-dan", "account:dan", "12D3dan");
  auto via_candidates = book_->AccountForPeerId("12D3dan", {"account:someone", "account:dan"});
  ASSERT_TRUE(via_candidates);
  EXPECT_EQ(*via_candidates, std::optional<std::string>{"account:dan"});
  auto via_any_contact = book_->AccountForPeerId("12D3dan", {});
  ASSERT_TRUE(via_any_contact);
  EXPECT_EQ(*via_any_contact, std::optional<std::string>{"account:dan"});
  auto unknown = book_->AccountForPeerId("12D3nobody", {"account:dan"});
  ASSERT_TRUE(unknown);
  EXPECT_FALSE(unknown->has_value());
}

} // namespace
} // namespace pp::core
