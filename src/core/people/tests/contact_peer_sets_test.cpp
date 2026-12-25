#include "core/people/ContactPeerSets.h"
#include "core/people/ContactIdentity.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

const std::string kA = "12D3KooWAlicePhoneAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const std::string kB = "12D3KooWBobLaptopBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

Contact MakeContact(const std::string& peer_id, const TrustLevel trust = TrustLevel::Unknown,
                    std::vector<std::string> multiaddrs = {}) {
  Contact c;
  c.id = "c-" + peer_id;
  c.display_name = peer_id;
  if (!peer_id.empty()) {
    c.ids.push_back({ContactIdKind::PeerId, peer_id, true});
  }
  c.multiaddrs = std::move(multiaddrs);
  c.trust = trust;
  c.local.trust = trust;
  return c;
}

TEST(ContactPeerSetsTest, PeerIdsComeOnceInTheBooksOrder) {
  const std::vector<Contact> book = {MakeContact(kB), MakeContact(kA), MakeContact(kB)};
  EXPECT_EQ(ContactPeerIds(book), (std::vector<std::string>{kB, kA}));
  EXPECT_TRUE(ContactPeerIds({}).empty());
}

TEST(ContactPeerSetsTest, OnlyFriendlyContactsAreFriendlyPeers) {
  const std::vector<Contact> book = {MakeContact(kA, TrustLevel::Friendly), MakeContact(kB),
                                     MakeContact("12D3KooWBlocked", TrustLevel::Blocked)};
  EXPECT_EQ(FriendlyPeerIds(book), (std::unordered_set<std::string>{kA}));
  EXPECT_TRUE(FriendlyPeerIds({MakeContact("", TrustLevel::Friendly)}).empty()) << "no empty PeerId";
}

// A contact's hop row: its PeerId and the addresses naming it; all its addresses when none does.
TEST(ContactPeerSetsTest, AHopRowKeepsTheAddressesThatNameItsPeer) {
  const std::string mine = "/ip4/10.0.0.2/udp/443/adp/2/p2p/" + kA;
  const std::string other = "/ip4/10.0.0.3/udp/443/adp/2/p2p/" + kB;
  const std::string bare = "/ip4/10.0.0.4/udp/443/adp/2";
  const std::vector<Contact> book = {
      MakeContact(kA, TrustLevel::Unknown, {other, mine}),
      MakeContact(kB, TrustLevel::Friendly, {bare}),
      MakeContact(kA, TrustLevel::Friendly, {mine}), // the same PeerId again
      MakeContact("12D3KooWBlocked", TrustLevel::Blocked, {bare}),
      MakeContact(""), // no PeerId: no hop
  };
  const std::vector<ContactHopRow> rows = ContactHopRows(book);
  ASSERT_EQ(rows.size(), 2u);
  EXPECT_EQ(rows[0], (ContactHopRow{kA, {mine}}));
  EXPECT_EQ(rows[1], (ContactHopRow{kB, {bare}})) << "no address names it: all of them";
}

TEST(ContactPeerSetsTest, DisclosureSetsFollowTrust) {
  Contact plain = MakeContact(kA);
  plain.ids.push_back({ContactIdKind::Account, "account:plain", false});
  Contact friendly = MakeContact(kB, TrustLevel::Friendly);
  friendly.ids.push_back({ContactIdKind::Account, "account:friend", false});
  Contact blocked = MakeContact("12D3KooWBlocked", TrustLevel::Blocked);
  blocked.ids.push_back({ContactIdKind::Account, "account:blocked", false});

  const ContactDisclosureSets sets = BuildContactDisclosureSets({plain, friendly, blocked}, {"12D3KooWOwnTablet", ""});
  EXPECT_EQ(sets.contacts,
            (std::unordered_set<std::string>{kA, "account:plain", kB, "account:friend", "12D3KooWOwnTablet"}));
  EXPECT_EQ(sets.friendly, (std::unordered_set<std::string>{kB, "account:friend", "12D3KooWOwnTablet"}));
  EXPECT_EQ(sets.blocked, (std::unordered_set<std::string>{"12D3KooWBlocked", "account:blocked"}));
}

// From the address book's PeerId helpers (ContactIdentity.h), as they were checked beside the hop policy.
TEST(ContactPeerSetsTest, ContactPeerIdHelpers) {
  const std::vector<Contact> contacts = {MakeContact("12D3KooWFriend")};
  EXPECT_TRUE(IsContactPeerId(contacts, "12D3KooWFriend"));
  EXPECT_FALSE(IsContactPeerId(contacts, "other"));
  EXPECT_EQ(ContactPeerIds(contacts).size(), 1u);
}

// The trusted relays' contact half: the Friendly contacts' PeerIds, not a plain contact's. The org seeds' half, and
// keeping the hops in their order, are the mesh's (TrustedRelayPeerIds, KeepTrustedRelays) with the same strings.
TEST(ContactPeerSetsTest, TrustedRelaysAreFriendlyContacts) {
  const std::vector<Contact> book = {MakeContact("12D3KooWFriend", TrustLevel::Friendly),
                                     MakeContact("12D3KooWPlain")};
  EXPECT_EQ(FriendlyPeerIds(book), (std::unordered_set<std::string>{"12D3KooWFriend"}));
}

// The address book decides who may learn our address: the sets the mesh's disclosure policy is built from, with the
// inputs the policy's own case had. "Everyone" is the policy's, not the sets'.
TEST(ContactPeerSetsTest, ContactsFriendlyAndBlockedByTrust) {
  const auto make = [](const std::string& peer_id, const std::string& account_id, const TrustLevel trust) {
    Contact c = MakeContact(peer_id, trust);
    c.ids.push_back({ContactIdKind::Account, account_id, false});
    return c;
  };
  const std::vector<Contact> book = {
      make("12D3KooWPlain", "account:plain", TrustLevel::Unknown),
      make("12D3KooWFriend", "account:friend", TrustLevel::Friendly),
      make("12D3KooWBlocked", "account:blocked", TrustLevel::Blocked),
  };
  const ContactDisclosureSets sets = BuildContactDisclosureSets(book);
  EXPECT_EQ(sets.contacts, (std::unordered_set<std::string>{"12D3KooWPlain", "account:plain", "12D3KooWFriend",
                                                            "account:friend"}))
      << "a Blocked contact is not a contact here";
  EXPECT_EQ(sets.friendly, (std::unordered_set<std::string>{"12D3KooWFriend", "account:friend"}));
  EXPECT_EQ(sets.blocked, (std::unordered_set<std::string>{"12D3KooWBlocked", "account:blocked"}));
}

} // namespace
} // namespace pp::core
