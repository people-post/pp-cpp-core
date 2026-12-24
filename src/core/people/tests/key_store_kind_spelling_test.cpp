#include "core/directory/DirectoryCodecs.h"
#include "core/people/PeerKemKeyStore.h"
#include "core/people/PeerSigningKeyStore.h"
#include "core/people/tests/TestAccount.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

// Identity's key stores spell the kinds in their own words (they include no directory header); the directory's
// codec spells them for contacts and the wire. Above both, this holds the two spellings equal: a key kept under a
// contact's id kind is the key looked up under it.
TEST(KeyStoreKindSpelling, TheStoresTakeTheCodecsAccountAndPeerIdKinds) {
  const test::TestAccount alice = test::TestAccount::Make();
  const std::string account = ContactIdKindToString(ContactIdKind::Account);
  const std::string peer_id = ContactIdKindToString(ContactIdKind::PeerId);

  PeerSigningKeyStore signing;
  EXPECT_TRUE(signing.Put(account, alice.account_id, {alice.TypedSigningPublicB64(), "test", std::nullopt}));
  EXPECT_TRUE(signing.Get(account, alice.account_id).has_value());
  const std::string device_key = test::TypedSigningB64(alice.device.signing_public);
  EXPECT_TRUE(signing.Put(peer_id, alice.device.peer_id, {device_key, "test", std::nullopt}));
  EXPECT_TRUE(signing.Get(peer_id, alice.device.peer_id).has_value());

  PeerKemKeyStore kem;
  PeerKemKeyRecord record;
  record.kem_public_key_b64 = alice.TypedKemPublicB64();
  record.signing_public_key_b64 = alice.TypedSigningPublicB64();
  record.kem_binding_b64 = alice.KemBindingB64();
  record.source = "test";
  EXPECT_TRUE(kem.Put(account, alice.account_id, record));
  EXPECT_TRUE(kem.Get(account, alice.account_id).has_value());
  EXPECT_FALSE(kem.Put(peer_id, alice.account_id, record)) << "a KEM key is kept only under the account";
}

} // namespace
} // namespace pp::core
