// Who owns a relay (pp-specs contracts/relay/NODE_RELAY_RECORDS.md § Ownership): the certificate's `owner` entry and the
// card's `owned_relays`, both ways.

#include "core/net/certificate/RelayOwnership.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "core/crypto/SignedBytes.h"

#include <gtest/gtest.h>

#include <string>
#include <vector>

namespace pp::core {
namespace {

using pp::ExtArea;
using test::ReceiptWorld;
using test::World;

TEST(RelayOwnershipTest, TheOwnerEntryIsTheProvidersIdAsLenUtf8) {
  const std::string provider = World().provider.account_id;
  const ExtArea ext = WithRelayOwner({}, provider).value();
  const ExtArea::Entry* entry = ext.Find(kRelayOwnerEntryType);
  ASSERT_NE(entry, nullptr);
  EXPECT_FALSE(entry->IsCritical());
  SignedBlobReader in(entry->value);
  EXPECT_EQ(in.Utf8(), provider);
  EXPECT_TRUE(in.Done());
  EXPECT_EQ(RelayCertificateOwner(ReceiptWorld::Held(World().CertificateBlob(1, provider))), provider);
}

TEST(RelayOwnershipTest, TheOwnerEntryKeepsOtherEntriesAndReplacesItself) {
  const ExtArea base = ExtArea::FromEntries({{.type = 0x0042, .value = {1}}}).value();
  const ExtArea once = WithRelayOwner(base, "account:a").value();
  const ExtArea twice = WithRelayOwner(once, "account:b").value();
  EXPECT_EQ(twice.entries().size(), 2u);
  EXPECT_NE(twice.Find(0x0042), nullptr);
  EXPECT_FALSE(WithRelayOwner({}, ""));
  EXPECT_FALSE(WithRelayOwner({}, std::string(kMaxProviderIdBytes + 1, 'a')));
}

TEST(RelayOwnershipTest, AMalformedOrMissingOwnerNamesNone) {
  RelayCertificate certificate = ReceiptWorld::Held(World().CertificateBlob(1, World().provider.account_id));
  certificate.body.ext = {};
  EXPECT_FALSE(RelayCertificateOwner(certificate));
  certificate.body.ext =
      ExtArea::FromEntries({{.type = kRelayOwnerEntryType, .value = {0, 0, 0, 0, 0, 0, 0, 9, 'a'}}}).value();
  EXPECT_FALSE(RelayCertificateOwner(certificate)) << "a length past the end";
}

TEST(RelayOwnershipTest, BothHalvesMustAgree) {
  const std::string provider = World().provider.account_id;
  const RelayCertificate owned = ReceiptWorld::Held(World().CertificateBlob(1, provider));
  const RelayCertificate others = ReceiptWorld::Held(World().CertificateBlob(1, World().other.account_id));
  EXPECT_TRUE(OwnsRelayBothWays(provider, {World().relay_id}, owned));
  EXPECT_FALSE(OwnsRelayBothWays(provider, {}, owned)) << "the card does not list it";
  EXPECT_FALSE(OwnsRelayBothWays(provider, {World().relay_id}, others)) << "the certificate names another";
  EXPECT_FALSE(OwnsRelayBothWays(World().other.account_id, {World().relay_id}, owned));
}

} // namespace
} // namespace pp::core
