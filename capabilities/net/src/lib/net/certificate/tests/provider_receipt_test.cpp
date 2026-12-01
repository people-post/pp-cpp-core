// The provider receipt and its revoke (pp-specs contracts/relay/PROVIDER_RECEIPT.md): the signed bytes, the JSON, the
// issuing rules, and each step of how a service verifies one, in the contract's order.

#include "lib/net/certificate/ProviderReceipt.h"

#include "lib/net/certificate/tests/ReceiptTestKeys.h"

#include "common/ValueJson.h"
#include "foundation/crypto/SignedBytes.h"
#include "foundation/error/AppError.h"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <tuple>
#include <vector>

namespace pbr {
namespace {

using pp::ExtArea;
using test::FixedReceiptId;
using test::kReceiptDayMs;
using test::kReceiptMinuteMs;
using test::kReceiptNowMs;
using test::World;
using V = ProviderReceiptVerdict;

ProviderReceiptTerms Terms(const ProviderReceiptSigner& signer = {}, std::vector<std::string> services = {}) {
  return ProviderReceiptTerms{.provider = World().provider.account_id,
                              .signer = signer,
                              .account_id = World().account.account_id,
                              .services = std::move(services),
                              .issued_at = kReceiptNowMs,
                              .receipt_id = FixedReceiptId()};
}

/** A receipt signed by the provider's key (signer `provider`) or the relay's signing key. */
ProviderReceipt Issued(const ProviderReceiptSigner& signer = {}, std::vector<std::string> services = {}) {
  const auto& key = signer.IsProvider() ? World().provider : World().relay_signing;
  return IssueProviderReceipt(Terms(signer, std::move(services)), key.Signer()).value();
}

/** `receipt` (its fields edited) signed again by `key`. */
Object Resigned(ProviderReceipt receipt, const test::SeededKey& key) {
  return ProviderReceiptToJson(SignProviderReceipt(std::move(receipt), key.Signer()).value());
}

ReceiptRequester ByAccountKey(const test::SeededKey& account = World().account) {
  return ReceiptRequester{.account_id = account.account_id, .signing_key_b64 = account.typed_key_b64};
}

ReceiptRequester ByDevice(const bool card_lists_device = true, const std::string& amp_peer_id = "") {
  return ReceiptRequester{.account_id = World().account.account_id,
                          .signing_key_b64 = World().device.typed_key_b64,
                          .account_card = World().AccountCardListingDevice(card_lists_device),
                          .amp_peer_id = amp_peer_id};
}

const ProviderAuthority& Authority() {
  static const ProviderAuthority authority = World().Authority();
  return authority;
}

V Verify(const Object& json, const ReceiptRequester& requester = ByAccountKey(),
         const std::vector<ProviderReceiptRevoke>& revokes = {}, const int64_t now_ms = kReceiptNowMs,
         const std::string& service = kReceiptServiceRelay, const ProviderAuthority& authority = Authority()) {
  const ProviderReceiptCheck check = VerifyProviderReceipt(json, service, authority, requester, revokes, now_ms);
  EXPECT_EQ(check.accepted(), check.detail.empty()) << check.detail;
  return check.verdict;
}

ProviderReceiptRevoke RevokeAt(const int64_t revoked_at, const test::SeededKey& key = World().relay_signing) {
  ProviderReceiptRevoke revoke{.provider = World().provider.account_id,
                               .signer = World().RelaySigner(),
                               .account_id = World().account.account_id,
                               .revoked_at = revoked_at};
  return SignProviderReceiptRevoke(std::move(revoke), key.Signer()).value();
}

TEST(ProviderReceiptTest, TheSignedBytesFollowTheLayout) {
  const ProviderReceipt receipt = Issued();
  const ByteVector bytes = ProviderReceiptSignedBytes(receipt);
  const std::string domain = kProviderReceiptDomain;
  ASSERT_GT(bytes.size(), domain.size() + 2);
  EXPECT_EQ(std::string(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(domain.size())), domain);
  EXPECT_EQ(SignedBytesVersion(bytes), kProviderReceiptVersion);
  const ByteVector expected = SignedBytesWriter(kProviderReceiptDomain, 1)
                                  .Utf8(receipt.provider)
                                  .U8(1)
                                  .Utf8(receipt.account_id)
                                  .U8(0)
                                  .Raw(FixedReceiptId())
                                  .I64(kReceiptNowMs)
                                  .I64(kReceiptNowMs + 7 * kReceiptDayMs)
                                  .Finish({});
  EXPECT_EQ(bytes, expected);

  const ProviderReceipt by_relay = Issued(World().RelaySigner(), {"relay", "llm"});
  EXPECT_EQ(by_relay.services, (std::vector<std::string>{"llm", "relay"})) << "written ascending";
  const ByteVector relay_expected = SignedBytesWriter(kProviderReceiptDomain, 1)
                                        .Utf8(receipt.provider)
                                        .U8(2)
                                        .Raw(World().relay_id.raw())
                                        .Utf8(receipt.account_id)
                                        .U8(2)
                                        .Utf8("llm")
                                        .Utf8("relay")
                                        .Raw(FixedReceiptId())
                                        .I64(kReceiptNowMs)
                                        .I64(kReceiptNowMs + 7 * kReceiptDayMs)
                                        .Finish({});
  EXPECT_EQ(ProviderReceiptSignedBytes(by_relay), relay_expected);
}

TEST(ProviderReceiptTest, TheRevokeSignedBytesFollowTheLayout) {
  const ProviderReceiptRevoke revoke = RevokeAt(kReceiptNowMs);
  const ByteVector expected = SignedBytesWriter(kProviderReceiptRevokeDomain, 1)
                                  .Utf8(revoke.provider)
                                  .U8(2)
                                  .Raw(World().relay_id.raw())
                                  .Utf8(revoke.account_id)
                                  .I64(kReceiptNowMs)
                                  .Finish({});
  EXPECT_EQ(ProviderReceiptRevokeSignedBytes(revoke), expected);
}

TEST(ProviderReceiptTest, TheJsonReadsBackAndKeepsItsArea) {
  ProviderReceiptTerms terms = Terms(World().RelaySigner(), {"llm"});
  terms.ext = ExtArea::FromEntries({{.type = 0x0042, .value = {1, 2}}}).value();
  const ProviderReceipt issued = IssueProviderReceipt(terms, World().relay_signing.Signer()).value();
  Object json = ProviderReceiptToJson(issued);
  EXPECT_EQ(json.getString("signer").value_or(""), World().relay_id.ToString());
  EXPECT_EQ(json.getString("receipt_id").value_or(""), "000102030405060708090a0b0c0d0e0f");
  json.set("unknown_key", std::string("ignored"));
  ProviderReceipt received;
  const auto check = ReceiveProviderReceipt(json, Authority(), kReceiptNowMs, &received);
  ASSERT_TRUE(check.accepted()) << check.detail;
  EXPECT_EQ(received, issued);
  EXPECT_EQ(pp::common::DumpJson(ProviderReceiptToJson(received)), pp::common::DumpJson(ProviderReceiptToJson(issued)));
  EXPECT_EQ(ProviderReceiptToJson(Issued()).getString("services").value_or(""), "all");
}

TEST(ProviderReceiptTest, TheAppReadsItsReceiptBackWithoutAKey) {
  const ProviderReceipt issued = Issued({}, {"relay"});
  EXPECT_EQ(ProviderReceiptFromJson(ProviderReceiptToJson(issued)).value(), issued);
  Object newer = ProviderReceiptToJson(issued);
  newer.set(kProviderReceiptVersionKey, int64_t{2});
  ASSERT_FALSE(ProviderReceiptFromJson(newer));
  EXPECT_TRUE(AppError::IsNewerFormat(ProviderReceiptFromJson(newer).error()));
  newer.erase(kProviderReceiptVersionKey);
  ASSERT_FALSE(ProviderReceiptFromJson(newer));
  EXPECT_FALSE(AppError::IsNewerFormat(ProviderReceiptFromJson(newer).error()));
  const ProviderReceiptRevoke revoke = RevokeAt(kReceiptNowMs);
  EXPECT_EQ(ProviderReceiptRevokeFromJson(ProviderReceiptRevokeToJson(revoke)).value(), revoke);
}

TEST(ProviderReceiptTest, IssuingChecksTheTerms) {
  const auto& sign = World().provider.Signer();
  EXPECT_FALSE(IssueProviderReceipt(Terms({}, {"relay", "relay"}), sign)) << "a name twice";
  EXPECT_FALSE(IssueProviderReceipt(Terms({}, {"vpn_egress"}), sign)) << "an underscore";
  EXPECT_FALSE(IssueProviderReceipt(Terms({}, {""}), sign)) << "an empty name";
  EXPECT_FALSE(IssueProviderReceipt(Terms({}, {std::string(33, 'a')}), sign)) << "over 32 bytes";
  std::vector<std::string> seventeen;
  for (char c = 'a'; c < 'a' + 17; ++c) {
    seventeen.emplace_back(1, c);
  }
  EXPECT_FALSE(IssueProviderReceipt(Terms({}, seventeen), sign)) << "over 16 names";
  ProviderReceiptTerms long_lived = Terms();
  long_lived.lifetime_ms = kProviderReceiptMaxLifetimeMs + 1;
  EXPECT_FALSE(IssueProviderReceipt(long_lived, sign));
  ProviderReceiptTerms own = Terms();
  own.account_id = own.provider;
  EXPECT_TRUE(IssueProviderReceipt(own, sign)) << "the owner's devices use the owner's services by it";
  ProviderReceiptTerms no_id = Terms();
  no_id.receipt_id.reset();
  EXPECT_NE(IssueProviderReceipt(no_id, sign).value().receipt_id, IssueProviderReceipt(no_id, sign).value().receipt_id)
      << "random ids";
  EXPECT_EQ(Issued().expires_at - Issued().issued_at, kProviderReceiptLifetimeMs) << "7 days by default";
}

TEST(ProviderReceiptTest, BothSignersAreAccepted) {
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued())), V::Accepted);
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued(World().RelaySigner(), {"llm", "relay"}))), V::Accepted);
}

TEST(ProviderReceiptTest, Step1TheVersionComesFirst) {
  Object json = ProviderReceiptToJson(Issued());
  json.set(kProviderReceiptVersionKey, int64_t{2});
  json.set("signature", std::string("not even base64"));
  EXPECT_EQ(Verify(json), V::RelayUpgradeRequired);
  json.set(kProviderReceiptVersionKey, int64_t{0});
  EXPECT_EQ(Verify(json), V::ClientUpgradeRequired);
  json.erase(kProviderReceiptVersionKey);
  EXPECT_EQ(Verify(json), V::ClientUpgradeRequired);
}

TEST(ProviderReceiptTest, Step2FieldsOutOfBoundsAreInvalid) {
  const Object valid = ProviderReceiptToJson(Issued());
  const auto with = [&](const std::string& key, pp::common::Value value) {
    Object json = valid;
    json.set(key, std::move(value));
    return Verify(json);
  };
  EXPECT_EQ(with("receipt_id", std::string("000102030405060708090A0B0C0D0E0F")), V::InvalidReceipt) << "upper case";
  EXPECT_EQ(with("receipt_id", std::string("0001")), V::InvalidReceipt);
  EXPECT_EQ(with("signer", std::string("Provider")), V::InvalidReceipt);
  EXPECT_EQ(with("services", std::string("some")), V::InvalidReceipt);
  EXPECT_EQ(with("services", pp::common::makeArray({})), V::InvalidReceipt) << "a list holds at least one";
  EXPECT_EQ(with("services", pp::common::makeArray({pp::common::Value(int64_t{1})})), V::InvalidReceipt);
  EXPECT_EQ(with("provider", std::string(257, 'a')), V::InvalidReceipt);
  EXPECT_EQ(with("issued_at", std::string("now")), V::InvalidReceipt);
  EXPECT_EQ(with("ext_b64", std::string("AAAA")), V::InvalidReceipt);
  Object no_signature = valid;
  no_signature.erase("signature");
  EXPECT_EQ(Verify(no_signature), V::InvalidReceipt);
}

TEST(ProviderReceiptTest, Step2AServicesListIsAscendingWithoutRepeats) {
  for (const auto& services :
       std::vector<std::vector<std::string>>{{"relay", "llm"}, {"llm", "llm"}, {"", "llm"}, {"llm", "vpn_egress"}}) {
    ProviderReceipt receipt = Issued();
    receipt.services = services;
    EXPECT_EQ(Verify(Resigned(receipt, World().provider)), V::InvalidReceipt) << services[0] << "," << services[1];
  }
}

TEST(ProviderReceiptTest, Step3AnUnknownAlgorithmNeedsAnUpdate) {
  Object json = ProviderReceiptToJson(Issued());
  ByteVector signature = Base64Decode(json.getString("signature").value()).value();
  signature[0] = 0x7f;
  json.set("signature", Base64Encode(signature));
  EXPECT_EQ(Verify(json), V::RelayUpgradeRequired);
}

TEST(ProviderReceiptTest, Step4AnotherProvidersReceiptIsInvalid) {
  const ProviderAuthority others =
      ProviderAuthorityFromCard(World().other.Card({World().other.Device()}), {}, kReceiptNowMs).value();
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued()), ByAccountKey(), {}, kReceiptNowMs, kReceiptServiceRelay, others),
            V::InvalidReceipt);
}

TEST(ProviderReceiptTest, Step5TheSignerResolvesToOneKeyOfTheProvider) {
  const Object by_relay = ProviderReceiptToJson(Issued(World().RelaySigner()));
  const auto at = [&](const ProviderAuthority& authority) {
    return Verify(by_relay, ByAccountKey(), {}, kReceiptNowMs, kReceiptServiceRelay, authority);
  };
  EXPECT_EQ(at(World().Authority(false)), V::InvalidReceipt) << "the card does not list the relay";
  EXPECT_EQ(at(World().Authority(true, World().other.account_id)), V::InvalidReceipt) << "the certificate's owner";
  ProviderAuthority no_certificate = Authority();
  no_certificate.certificates.clear();
  EXPECT_EQ(at(no_certificate), V::InvalidReceipt);
  ProviderAuthority sold = Authority();
  sold.certificates.push_back(test::ReceiptWorld::Held(World().CertificateBlob(2, World().other.account_id)));
  EXPECT_EQ(at(sold), V::InvalidReceipt) << "the highest certificate names another owner";

  ProviderAuthority no_key = Authority();
  no_key.signing_key_b64.clear();
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued()), ByAccountKey(), {}, kReceiptNowMs, kReceiptServiceRelay, no_key),
            V::InvalidReceipt);
  ProviderAuthority wrong_key = Authority();
  wrong_key.signing_key_b64 = World().other.typed_key_b64;
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued()), ByAccountKey(), {}, kReceiptNowMs, kReceiptServiceRelay, wrong_key),
            V::InvalidReceipt)
      << "a key that does not hash to the provider";
}

TEST(ProviderReceiptTest, Step5OnlyTheRelaysNewestCertificateSigns) {
  // The operators rotated the relay's signing key (0x27, perhaps stolen) out at sequence 2, a certificate that
  // expires in a day. Once it has expired, the relay signs nothing: sequence 1, which never expires and certifies the
  // old key, must not come back (pp-browser SIGNED_FORMATS § 3.2: the highest sequence held, never a lower one).
  static const test::SeededKey rotated = test::SeededKey::Of("relay_signing_rotated", 0x28);
  ProviderAuthority rotated_out = Authority();
  rotated_out.certificates.push_back(test::ReceiptWorld::Held(
      World().CertificateBlob(2, World().provider.account_id, kReceiptNowMs + kReceiptDayMs, &rotated)));
  const ProviderReceiptSigner by_relay = World().RelaySigner();
  const Object by_old_key = ProviderReceiptToJson(Issued(by_relay));
  const Object by_new_key = Resigned(Issued(by_relay), rotated);
  const auto at = [&](const Object& json, const int64_t now_ms) {
    return Verify(json, ByAccountKey(), {}, now_ms, kReceiptServiceRelay, rotated_out);
  };
  EXPECT_EQ(at(by_old_key, kReceiptNowMs), V::InvalidReceipt) << "the old key is rotated out while sequence 2 holds";
  EXPECT_EQ(at(by_new_key, kReceiptNowMs), V::Accepted) << "the newest certificate's key signs";
  const int64_t later = kReceiptNowMs + 2 * kReceiptDayMs;
  EXPECT_EQ(at(by_old_key, later), V::InvalidReceipt) << "an older, unexpired certificate's key never comes back";
  EXPECT_EQ(at(by_new_key, later), V::InvalidReceipt) << "the newest certificate has expired: the relay signs nothing";

  EXPECT_EQ(
      ReceiveProviderReceiptRevoke(ProviderReceiptRevokeToJson(RevokeAt(kReceiptNowMs)), rotated_out, later).verdict,
      V::InvalidRevoke)
      << "nor does a revoke under the old key";
}

TEST(ProviderReceiptTest, Step6TheSignatureCoversEveryField) {
  EXPECT_EQ(Verify(Resigned(Issued(), World().other)), V::InvalidReceipt) << "another key as `provider`";
  EXPECT_EQ(Verify(Resigned(Issued(World().RelaySigner()), World().provider)), V::InvalidReceipt)
      << "signer the relay, signed by the provider";
  Object edited = ProviderReceiptToJson(Issued());
  edited.set("expires_at", kReceiptNowMs + 7 * kReceiptDayMs + 1);
  EXPECT_EQ(Verify(edited), V::InvalidReceipt);
  Object flipped = ProviderReceiptToJson(Issued());
  ByteVector signature = Base64Decode(flipped.getString("signature").value()).value();
  signature.back() ^= 0x01;
  flipped.set("signature", Base64Encode(signature));
  EXPECT_EQ(Verify(flipped), V::InvalidReceipt);
  Object added_area = ProviderReceiptToJson(Issued());
  added_area.set(kExtB64Key,
                 Base64Encode(ExtArea::FromEntries({{.type = 0x8042, .value = {1}}}).value().EncodeEntries()));
  EXPECT_EQ(Verify(added_area), V::InvalidReceipt) << "an unsigned area never says update";
}

TEST(ProviderReceiptTest, Step7AnUnknownCriticalEntryNeedsAnUpdateAndANonCriticalOneIsKept) {
  ProviderReceipt critical = Issued();
  critical.ext = ExtArea::FromEntries({{.type = 0x8042, .value = {1}}}).value();
  EXPECT_EQ(Verify(Resigned(critical, World().provider)), V::RelayUpgradeRequired);
  ProviderReceipt kept = Issued();
  kept.ext = ExtArea::FromEntries({{.type = 0x0042, .value = {1}}}).value();
  ProviderReceipt received;
  const Object json = Resigned(kept, World().provider);
  ASSERT_TRUE(
      VerifyProviderReceipt(json, kReceiptServiceRelay, Authority(), ByAccountKey(), {}, kReceiptNowMs, &received)
          .accepted());
  EXPECT_EQ(received.ext, kept.ext);
}

TEST(ProviderReceiptTest, Step8TheTime) {
  const Object json = ProviderReceiptToJson(Issued());
  const int64_t expires = kReceiptNowMs + 7 * kReceiptDayMs;
  EXPECT_EQ(Verify(json, ByAccountKey(), {}, expires - 1), V::Accepted);
  EXPECT_EQ(Verify(json, ByAccountKey(), {}, expires), V::ReceiptExpired);
  EXPECT_EQ(Verify(json, ByAccountKey(), {}, kReceiptNowMs - 5 * kReceiptMinuteMs), V::Accepted) << "5 minutes skew";
  EXPECT_EQ(Verify(json, ByAccountKey(), {}, kReceiptNowMs - 6 * kReceiptMinuteMs), V::InvalidReceipt);

  const auto lasting = [](const int64_t issued_at, const int64_t expires_at) {
    ProviderReceipt receipt = Issued();
    receipt.issued_at = issued_at;
    receipt.expires_at = expires_at;
    return Verify(Resigned(receipt, World().provider));
  };
  EXPECT_EQ(lasting(kReceiptNowMs, kReceiptNowMs + kProviderReceiptMaxLifetimeMs), V::Accepted) << "30 days";
  EXPECT_EQ(lasting(kReceiptNowMs, kReceiptNowMs + kProviderReceiptMaxLifetimeMs + 1), V::InvalidReceipt);
  EXPECT_EQ(lasting(kReceiptNowMs, kReceiptNowMs), V::InvalidReceipt) << "no lifetime";
  EXPECT_EQ(lasting(kReceiptNowMs, kReceiptNowMs - 1), V::InvalidReceipt);
  EXPECT_EQ(lasting(INT64_MIN, kReceiptNowMs + kReceiptDayMs), V::InvalidReceipt) << "no overflow";
}

TEST(ProviderReceiptTest, Step9TheServiceReadsOnlyItsOwnName) {
  const Object llm = ProviderReceiptToJson(Issued({}, {"llm"}));
  EXPECT_EQ(Verify(llm), V::ReceiptRequired);
  EXPECT_EQ(Verify(llm, ByAccountKey(), {}, kReceiptNowMs, kReceiptServiceLlm), V::Accepted);
  const Object unknown_names = ProviderReceiptToJson(Issued({}, {"later-service", "relay"}));
  EXPECT_EQ(Verify(unknown_names), V::Accepted) << "unknown names are kept and ignored";
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued()), ByAccountKey(), {}, kReceiptNowMs, kReceiptServiceEgress),
            V::Accepted)
      << "all";
}

TEST(ProviderReceiptTest, Step10ARevokeAtOrAfterIssueEndsIt) {
  const Object json = ProviderReceiptToJson(Issued());
  EXPECT_EQ(Verify(json, ByAccountKey(), {RevokeAt(kReceiptNowMs)}), V::ReceiptRevoked);
  EXPECT_EQ(Verify(json, ByAccountKey(), {RevokeAt(kReceiptNowMs - 1)}), V::Accepted) << "issued after the revoke";
  ProviderReceiptRevoke others = RevokeAt(kReceiptNowMs);
  others.account_id = World().other.account_id;
  EXPECT_EQ(Verify(json, ByAccountKey(), {others}), V::Accepted) << "another account's revoke";
  EXPECT_EQ(Verify(ProviderReceiptToJson(Issued({}, {"llm"})), ByAccountKey(), {RevokeAt(kReceiptNowMs)}, kReceiptNowMs,
                   kReceiptServiceLlm),
            V::ReceiptRevoked)
      << "whatever its services";
}

TEST(ProviderReceiptTest, Step11TheRequestIsTheAccountsOrADeviceOnItsNewestCard) {
  const Object json = ProviderReceiptToJson(Issued());
  EXPECT_EQ(Verify(json, ByAccountKey(World().other)), V::InvalidReceipt) << "signed for another account";
  ReceiptRequester other_key = ByAccountKey();
  other_key.signing_key_b64 = World().other.typed_key_b64;
  EXPECT_EQ(Verify(json, other_key), V::AccountCardMismatch) << "neither the account key nor a device on a card";
  EXPECT_EQ(Verify(json, ByDevice()), V::Accepted) << "over HTTPS";
  EXPECT_EQ(Verify(json, ByDevice(true, World().device.peer_id)), V::Accepted) << "over Amp from its PeerId";
  EXPECT_EQ(Verify(json, ByDevice(true, World().account.peer_id)), V::AccountCardMismatch) << "another PeerId";
  EXPECT_EQ(Verify(json, ByDevice(false)), V::AccountCardMismatch) << "not on the newest card";
  ReceiptRequester no_card = ByDevice();
  no_card.account_card.reset();
  EXPECT_EQ(Verify(json, no_card), V::AccountCardMismatch);
  ReceiptRequester forged_card = ByDevice();
  forged_card.account_card->nickname = "edited";
  EXPECT_EQ(Verify(json, forged_card), V::InvalidAccountCard);
  ReceiptRequester others_card = ByDevice();
  others_card.account_card = World().other.Card({World().device.Device()});
  EXPECT_EQ(Verify(json, others_card), V::AccountCardMismatch);
}

TEST(ProviderReceiptTest, AKeptReceiptIsCheckedPerRequest) {
  ProviderReceipt kept;
  ASSERT_TRUE(ReceiveProviderReceipt(ProviderReceiptToJson(Issued()), Authority(), kReceiptNowMs, &kept).accepted());
  const ProviderReceiptRevoke revoke = RevokeAt(kReceiptNowMs + kReceiptDayMs);
  EXPECT_TRUE(CheckReceiptForRequest(kept, kReceiptServiceRelay, ByAccountKey(), {}, kReceiptNowMs).accepted());
  EXPECT_EQ(CheckReceiptForRequest(kept, kReceiptServiceRelay, ByAccountKey(), {&revoke, 1}, kReceiptNowMs).verdict,
            V::ReceiptRevoked);
  EXPECT_EQ(CheckReceiptForRequest(kept, kReceiptServiceRelay, ByAccountKey(), {}, kept.expires_at).verdict,
            V::ReceiptExpired);
}

TEST(ProviderReceiptTest, ARevokeIsCheckedAsAReceiptIs) {
  const ProviderAuthority& authority = Authority();
  const auto receive = [&](const Object& json, const int64_t now_ms = kReceiptNowMs) {
    return ReceiveProviderReceiptRevoke(json, authority, now_ms).verdict;
  };
  ProviderReceiptRevoke received;
  ASSERT_TRUE(ReceiveProviderReceiptRevoke(ProviderReceiptRevokeToJson(RevokeAt(kReceiptNowMs)), authority,
                                           kReceiptNowMs, &received)
                  .accepted());
  EXPECT_EQ(received.revoked_at, kReceiptNowMs);
  EXPECT_EQ(received.signer, World().RelaySigner());
  const auto by_provider = IssueProviderReceiptRevoke(World().provider.account_id, {}, World().account.account_id,
                                                      kReceiptNowMs, World().provider.Signer());
  EXPECT_EQ(receive(ProviderReceiptRevokeToJson(by_provider.value())), V::Accepted);
  EXPECT_EQ(receive(ProviderReceiptRevokeToJson(RevokeAt(kReceiptNowMs, World().other))), V::InvalidRevoke);
  EXPECT_EQ(receive(ProviderReceiptRevokeToJson(RevokeAt(kReceiptNowMs + 6 * kReceiptMinuteMs))), V::InvalidRevoke);
  EXPECT_EQ(receive(ProviderReceiptRevokeToJson(RevokeAt(kReceiptNowMs + 5 * kReceiptMinuteMs))), V::Accepted);
  ProviderReceiptRevoke own = RevokeAt(kReceiptNowMs);
  own.account_id = own.provider;
  EXPECT_EQ(
      receive(ProviderReceiptRevokeToJson(SignProviderReceiptRevoke(own, World().relay_signing.Signer()).value())),
      V::InvalidRevoke);
  EXPECT_FALSE(IssueProviderReceiptRevoke(own.provider, {}, own.provider, kReceiptNowMs, World().provider.Signer()));
  Object newer = ProviderReceiptRevokeToJson(RevokeAt(kReceiptNowMs));
  newer.set(kProviderReceiptRevokeVersionKey, int64_t{2});
  EXPECT_EQ(receive(newer), V::RelayUpgradeRequired);
  newer.erase(kProviderReceiptRevokeVersionKey);
  EXPECT_EQ(receive(newer), V::ClientUpgradeRequired);
}

TEST(ProviderReceiptTest, RevokesAreKeptHighestFirstFor30Days) {
  std::vector<ProviderReceiptRevoke> held;
  const ProviderReceiptRevoke first = RevokeAt(kReceiptNowMs);
  EXPECT_TRUE(KeepProviderReceiptRevoke(held, first, kReceiptNowMs));
  EXPECT_FALSE(KeepProviderReceiptRevoke(held, first, kReceiptNowMs)) << "applying one twice changes nothing";
  EXPECT_FALSE(KeepProviderReceiptRevoke(held, RevokeAt(kReceiptNowMs - 1), kReceiptNowMs)) << "an older one";
  EXPECT_TRUE(KeepProviderReceiptRevoke(held, RevokeAt(kReceiptNowMs + 1), kReceiptNowMs));
  ASSERT_EQ(held.size(), 1u);
  EXPECT_EQ(held[0].revoked_at, kReceiptNowMs + 1);
  ProviderReceiptRevoke others = RevokeAt(kReceiptNowMs);
  others.account_id = World().other.account_id;
  EXPECT_TRUE(KeepProviderReceiptRevoke(held, others, kReceiptNowMs));
  EXPECT_EQ(held.size(), 2u);
  const int64_t later = kReceiptNowMs + 1 + kProviderReceiptMaxLifetimeMs;
  EXPECT_TRUE(KeepProviderReceiptRevoke(held, RevokeAt(later), later));
  ASSERT_EQ(held.size(), 1u) << "both earlier ones lapsed";
  EXPECT_EQ(held[0].revoked_at, later);
}

TEST(ProviderReceiptTest, TheAppRenewsWithTwoDaysLeft) {
  const ProviderReceipt receipt = Issued();
  EXPECT_FALSE(ProviderReceiptDueForRenewal(receipt, receipt.expires_at - kProviderReceiptRenewBeforeMs - 1));
  EXPECT_TRUE(ProviderReceiptDueForRenewal(receipt, receipt.expires_at - kProviderReceiptRenewBeforeMs));
}

TEST(ProviderReceiptTest, EachVerdictHasTheContractsCodeAndStatus) {
  const std::vector<std::tuple<V, std::string, int>> table = {
      {V::Accepted, "accepted", 200},
      {V::ClientUpgradeRequired, "client_upgrade_required", 426},
      {V::RelayUpgradeRequired, "relay_upgrade_required", 400},
      {V::InvalidReceipt, "invalid_receipt", 401},
      {V::ReceiptExpired, "receipt_expired", 401},
      {V::ReceiptRequired, "receipt_required", 403},
      {V::ReceiptRevoked, "receipt_revoked", 403},
      {V::InvalidAccountCard, "invalid_account_card", 400},
      {V::AccountCardMismatch, "account_card_mismatch", 400},
      {V::InvalidRevoke, "invalid_revoke", 400},
  };
  for (const auto& [verdict, name, status] : table) {
    EXPECT_EQ(ProviderReceiptVerdictName(verdict), name);
    EXPECT_EQ(ProviderReceiptVerdictStatus(verdict), status) << name;
  }
}

TEST(ProviderReceiptTest, TheSignerReadsAsItIsWritten) {
  EXPECT_EQ(ProviderReceiptSigner::Parse("provider"), ProviderReceiptSigner{});
  EXPECT_EQ(ProviderReceiptSigner::Parse(World().relay_id.ToString()), World().RelaySigner());
  EXPECT_FALSE(ProviderReceiptSigner::Parse(""));
  EXPECT_FALSE(ProviderReceiptSigner::Parse("relay:"));
  EXPECT_FALSE(ProviderReceiptSigner::Parse(World().provider.account_id)) << "an account is not a signer";
}

} // namespace
} // namespace pbr
