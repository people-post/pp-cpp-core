// Relay certificate version 2 (pp-specs contracts/relay/CERTIFICATE_V2.md): `bindings`, and no origin needed with the
// Amp binding; read only by a reader that asks for it (max_version 2), as a release-1 reader reads it "update needed".
// relay_certificate_v2_vectors.json holds its cases, apart from version 1's frozen file.
//
// ML-DSA signing is hedged: the committed certificates are frozen as written and must read as each case says; the rest
// of the file (keys from seeds, the relay id, the verdicts) is what the builders below make.

#include "lib/net/certificate/RelayCertificate.h"

#include "common/tests/VectorFile.h"
#include "foundation/crypto/CryptoUtil.h"
#include "foundation/crypto/MlDsa.h"
#include "foundation/crypto/TypedBlob.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace pbr {
namespace {

using pp::common::Array;
using pp::common::Object;
using pp::common::Value;
using test::VectorFile;
using test::WithoutKeys;

const VectorFile kVectors{PP_RELAY_CERTIFICATE_V2_VECTORS_PATH, "PP_WRITE_RELAY_CERTIFICATE_V2_VECTORS"};
const std::set<std::string> kSigned = {"certificate_b64"};

constexpr int64_t kIssuedAt = 1796083200000; // 2026-12-01T00:00:00Z
constexpr int64_t kNowMs = 1796169600000;    // 2026-12-02T00:00:00Z: the time every case is read at
const std::vector<std::string> kOrigins = {"https://relay.example/api/relay"};

struct SeededKey {
  std::string name;
  uint8_t seed = 0;
  MlDsaKeyPair pair;
  ByteVector typed;
};

SeededKey Seeded(const std::string& name, const uint8_t seed) {
  SeededKey key{.name = name, .seed = seed};
  key.pair = MlDsa::GenerateKeyPairFromSeed(ByteVector(pp::kMlDsa65SeedBytes, seed)).value();
  key.typed = TypedSigningPublicKey(key.pair.public_key).value();
  return key;
}

/** A person's relay at home: one operator (1 of 1), its node's transport key, a signing key. */
struct Keys {
  SeededKey op = Seeded("operator", 0x41);
  SeededKey transport = Seeded("transport", 0x51);
  SeededKey signing = Seeded("signing", 0x61);
};

const Keys& TheKeys() {
  static const Keys keys;
  return keys;
}

OperatorSet Founding() {
  return MakeOperatorSet(1, {TheKeys().op.typed}).value();
}

RelayCertificateBody Body(const uint8_t version, const uint64_t sequence, std::vector<std::string> origins,
                          const uint8_t bindings) {
  RelayCertificateBody body;
  body.version = version;
  body.founding = Founding();
  body.sequence = sequence;
  body.issued_at = kIssuedAt;
  body.origins = std::move(origins);
  body.transport_key = TheKeys().transport.typed;
  body.signing_key = TheKeys().signing.typed;
  body.bindings = version >= kRelayCertificateVersion2 ? bindings : 0;
  return body;
}

ByteVector Signed(const RelayCertificateBody& body) {
  return SignRelayCertificate(body, {OperatorSigner{.signer_index = 0, .secret_key = TheKeys().op.pair.secret_key}})
      .value();
}

struct Case {
  std::string name;
  std::string description;
  ByteVector certificate;
  /** The highest version the reader knows. */
  uint8_t max_version = kRelayCertificateVersion2;
  std::string verdict;
};

std::vector<Case> Fresh() {
  const uint8_t amp = kRelayBindingAmp;
  const uint8_t both = kRelayBindingHttps | kRelayBindingAmp;
  std::vector<Case> cases;
  cases.push_back({.name = "amp_only",
                   .description = "version 2, no origin, the Amp binding: a relay at home",
                   .certificate = Signed(Body(2, 1, {}, amp)),
                   .verdict = "accepted"});
  cases.push_back({.name = "both_bindings",
                   .description = "version 2 with an origin and both bindings",
                   .certificate = Signed(Body(2, 2, kOrigins, both)),
                   .verdict = "accepted"});
  cases.push_back({.name = "version_1_by_a_version_2_reader",
                   .description = "a version 1 certificate of the same relay: a version 2 reader accepts it",
                   .certificate = Signed(Body(1, 1, kOrigins, 0)),
                   .verdict = "accepted"});
  cases.push_back({.name = "amp_only_by_a_release_1_reader",
                   .description = "amp_only, read by a reader of version 1 only: update needed",
                   .certificate = Signed(Body(2, 1, {}, amp)),
                   .max_version = kRelayCertificateVersion,
                   .verdict = "needs_update"});
  cases.push_back({.name = "unknown_binding",
                   .description = "bindings with bit 2 set beside amp: update needed, never forged",
                   .certificate = Signed(Body(2, 3, {}, static_cast<uint8_t>(amp | 0x04))),
                   .verdict = "needs_update"});
  cases.push_back({.name = "no_binding",
                   .description = "bindings 0 and no origin: invalid",
                   .certificate = Signed(Body(2, 3, {}, 0)),
                   .verdict = "invalid"});
  cases.push_back({.name = "https_without_origin",
                   .description = "the https binding with no origin: invalid",
                   .certificate = Signed(Body(2, 3, {}, kRelayBindingHttps)),
                   .verdict = "invalid"});
  cases.push_back({.name = "origin_without_https",
                   .description = "an origin with the Amp binding alone: invalid",
                   .certificate = Signed(Body(2, 3, kOrigins, amp)),
                   .verdict = "invalid"});
  ByteVector version_3 = Signed(Body(2, 3, {}, amp));
  version_3[0] = 3;
  cases.push_back({.name = "version_3",
                   .description = "amp_only with version byte 3: update needed, nothing verified",
                   .certificate = version_3,
                   .verdict = "needs_update"});
  return cases;
}

std::string Verdict(const ByteVector& certificate, const uint8_t max_version) {
  return std::string(
      RelayCertificateVerdictName(ReceiveRelayCertificate(certificate, Founding().Id(), kNowMs, max_version).verdict));
}

Object BuildVectors(const std::vector<Case>& cases) {
  Object root;
  root.set("description",
           "Relay certificate version 2 (pp-specs contracts/relay/CERTIFICATE_V2.md): each case's "
           "certificate, the highest version its reader knows, and the verdict. Keys are ML-DSA-65 from "
           "a 32-byte seed of one repeated byte; signatures are hedged, so certificates are as written.");
  root.set("format", int64_t{1});
  root.set("now_ms", kNowMs);
  Object keys;
  for (const SeededKey* key : {&TheKeys().op, &TheKeys().transport, &TheKeys().signing}) {
    Object k;
    k.set("seed_hex", BytesToHex(ByteVector(pp::kMlDsa65SeedBytes, key->seed)));
    k.set("typed_public_key_b64", Base64Encode(key->typed));
    keys.set(key->name, k);
  }
  root.set("keys", keys);
  root.set("relay_id", Founding().Id().ToString());
  std::vector<Value> rows;
  for (const Case& c : cases) {
    Object row;
    row.set("name", c.name);
    row.set("description", c.description);
    row.set("reader_max_version", int64_t{c.max_version});
    row.set("certificate_b64", Base64Encode(c.certificate));
    row.set("verdict", c.verdict);
    rows.push_back(pp::common::ObjectValue(std::move(row)));
  }
  root.set("cases", pp::common::makeArray(std::move(rows)));
  return root;
}

} // namespace

TEST(RelayCertificateV2Test, EveryCaseReadsAsItSays) {
  for (const Case& c : Fresh()) {
    EXPECT_EQ(Verdict(c.certificate, c.max_version), c.verdict) << c.name;
  }
}

TEST(RelayCertificateV2Test, TheAmpOnlyCertificateCarriesItsBindingsAndAudience) {
  const auto check = ReceiveRelayCertificate(Signed(Body(2, 1, {}, kRelayBindingAmp)), Founding().Id(), kNowMs,
                                             kRelayCertificateVersion2);
  ASSERT_TRUE(check.accepted()) << check.detail;
  EXPECT_EQ(check.certificate->body.version, kRelayCertificateVersion2);
  EXPECT_EQ(check.certificate->body.Bindings(), kRelayBindingAmp);
  EXPECT_TRUE(check.certificate->body.origins.empty());
  EXPECT_FALSE(check.certificate->audience_peer_id.empty());
  EXPECT_EQ(check.certificate->relay_id, Founding().Id());
}

TEST(RelayCertificateV2Test, VersionOneReadsAsHttpsAndItsBytesDoNotChange) {
  const RelayCertificateBody v1 = Body(1, 1, kOrigins, 0);
  EXPECT_EQ(v1.Bindings(), kRelayBindingHttps);
  const ByteVector signed_bytes = RelayCertificateSignedBytes(v1);
  EXPECT_EQ(signed_bytes[std::string_view(kRelayCertificateDomain).size() + 1], 1) << "u8 1 after the domain";
  const RelayCertificateBody v2 = Body(2, 1, kOrigins, kRelayBindingHttps | kRelayBindingAmp);
  EXPECT_EQ(RelayCertificateSignedBytes(v2).size(), signed_bytes.size() + 1) << "version 2 adds the bindings byte";
}

TEST(RelayCertificateV2Test, AHigherVersionTwoReplacesAVersionOneHeld) {
  const auto v1 = ReceiveRelayCertificate(Signed(Body(1, 1, kOrigins, 0)), Founding().Id(), kNowMs, 2);
  const auto v2 = ReceiveRelayCertificate(Signed(Body(2, 2, kOrigins, kRelayBindingHttps | kRelayBindingAmp)),
                                          Founding().Id(), kNowMs, 2);
  ASSERT_TRUE(v1.accepted() && v2.accepted());
  EXPECT_EQ(CompareRelayCertificates(&*v1.certificate, *v2.certificate), RelayCertificateOffer::Adopted);
  EXPECT_EQ(CompareRelayCertificates(&*v2.certificate, *v1.certificate), RelayCertificateOffer::Lower);
}

TEST(RelayCertificateV2Test, TheBodyDecodesBackForItsVersion) {
  const RelayCertificateBody body = Body(2, 1, {}, kRelayBindingAmp);
  const auto decoded = DecodeRelayCertificateBody(EncodeRelayCertificateBody(body), kRelayCertificateVersion2);
  ASSERT_TRUE(decoded) << decoded.error().message;
  EXPECT_EQ(*decoded, body);
  EXPECT_FALSE(DecodeRelayCertificateBody(EncodeRelayCertificateBody(body))) << "read as version 1: no origin";
}

TEST(RelayCertificateV2VectorsTest, WriteAFreshFileWhenAsked) {
  if (!kVectors.WriteRequested()) {
    GTEST_SKIP() << kVectors.SkipReason();
  }
  ASSERT_TRUE(kVectors.Write(BuildVectors(Fresh())));
}

// Until pp-specs at the pinned tag has the file (it arrives with this version), the committed-file checks skip.
TEST(RelayCertificateV2VectorsTest, TheCommittedFileIsWhatTheBuildersMakeAndReadsAsItSays) {
  if (!std::filesystem::exists(kVectors.committed_path())) {
    GTEST_SKIP() << "not in pp-specs at its pinned tag yet: " << kVectors.committed_path();
  }
  const Object file = kVectors.Read();
  EXPECT_EQ(VectorFile::Text(WithoutKeys(file, kSigned)), VectorFile::Text(WithoutKeys(BuildVectors(Fresh()), kSigned)))
      << kVectors.RegenerateHint();
  const Array* rows = file.getArray("cases");
  ASSERT_NE(rows, nullptr);
  for (const auto& value : rows->elements) {
    const Object* row = pp::common::asObject(value);
    ASSERT_NE(row, nullptr);
    const auto blob = Base64Decode(row->getString("certificate_b64").value_or(""));
    ASSERT_TRUE(blob) << row->getString("name").value_or("");
    EXPECT_EQ(Verdict(blob.value(), static_cast<uint8_t>(row->getIf<int64_t>("reader_max_version").value_or(1))),
              row->getString("verdict").value_or(""))
        << row->getString("name").value_or("");
  }
}

} // namespace pbr
