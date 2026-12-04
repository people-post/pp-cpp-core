// The shared files (pp-specs contracts/sharing/FILES.md): the envelope, never a secret, the certificate file.

#include "core/people/card/SharedFile.h"

#include "core/error/AppError.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

TEST(SharedFileTest, TheEnvelopeIsFormatAndVersionAndARequestsKindReadsAsItsFormat) {
  auto operation = ReadSharedFile(R"({"format":"pp-ledger-operation","version":1,"x":2})", 1024);
  ASSERT_TRUE(operation);
  EXPECT_EQ(operation->format, "pp-ledger-operation");
  EXPECT_EQ(operation->version, 1);
  auto request = ReadSharedFile(R"({"kind":"pp-relay-operator-request","version":1})", 1024);
  ASSERT_TRUE(request);
  EXPECT_EQ(request->format, "pp-relay-operator-request");
  EXPECT_FALSE(ReadSharedFile(R"({"version":1})", 1024));
  EXPECT_FALSE(ReadSharedFile(R"({"format":"x"})", 1024));
  EXPECT_FALSE(ReadSharedFile(R"([1])", 1024));
  EXPECT_FALSE(ReadSharedFile(R"({"format":"x","version":1})", 10));
}

TEST(SharedFileTest, AFileThatHoldsASecretIsRefusedAtAnyDepth) {
  EXPECT_FALSE(ReadSharedFile(R"({"format":"x","version":1,"seed_b64":"AA"})", 1024));
  EXPECT_FALSE(ReadSharedFile(R"({"format":"x","version":1,"a":[{"b":{"privateKey":"00"}}]})", 1024));
  EXPECT_FALSE(ReadSharedFile(R"({"kind":"pp-relay-operator-key","version":1})", 1024));
  EXPECT_FALSE(ReadSharedFile(R"({"format":"pp-ledger-key-backup","version":1})", 1024));
}

TEST(SharedFileTest, ACertificateFileRoundTripsAndAnUnknownKindIsRefused) {
  const CertificateFile file{.kind = kCertificateKindRelay, .note = "for people", .certificate = {1, 2, 3}};
  auto read = ReadCertificateFile(CertificateFileJson(file));
  ASSERT_TRUE(read) << read.error().message;
  EXPECT_EQ(*read, file);

  Object json = ParseObject(CertificateFileJson(file)).value();
  json.set("kind", "node-certificate");
  auto unknown = ReadCertificateFile(DumpJson(json));
  ASSERT_FALSE(unknown);
  EXPECT_NE(unknown.error().message.find("does not know"), std::string::npos);
  json.set("kind", kCertificateKindBeacon);
  json.set("version", int64_t{2});
  auto newer = ReadCertificateFile(DumpJson(json));
  ASSERT_FALSE(newer);
  EXPECT_TRUE(AppError::IsNewerFormat(newer.error()));
}

} // namespace
} // namespace pp::core
