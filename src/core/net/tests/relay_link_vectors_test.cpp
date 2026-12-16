// The node relay link's and the claim code's vectors (pp-specs contracts/relay/LINK.md, CLAIM.md): texts read (to their
// fields, or refused), fields written (text and QR forms), and the `claim` call's signed bytes. Every implementation
// (the app, a node writing its link or claim code, the node checking a claim) reads pp-specs'
// vectors/relay_link_vectors.json; PP_WRITE_RELAY_LINK_VECTORS=<path> writes a fresh one. Nothing in it is signed, so
// the committed file is exactly what the builders make.

#include "core/net/NodeClaimCode.h"
#include "core/net/RegistrationSignPayload.h"
#include "core/net/RelayLink.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/MlDsa.h"
#include "core/crypto/SignedBytes.h"
#include "core/crypto/TypedBlob.h"

#include "common/ValueJson.h"
#include "core/base/testing/VectorFile.h"

#include <gtest/gtest.h>

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using pp::common::Array;
using pp::common::Object;
using pp::common::ObjectValue;
using pp::common::Value;
using test::VectorFile;

const VectorFile kFile{PP_RELAY_LINK_VECTORS_PATH, "PP_WRITE_RELAY_LINK_VECTORS"};

const std::string kPeer = "QmZK5zMMKetdC61VXRmdnRxnVhbfjerPgCbyo1aZioyuU7";
const std::string kRelay = "relay:HtO2CqJvy6ZVqV-o3AqlfaXw--XK-dFS4ZqQdgzM-ak";
/** LINK.md § The largest link's relays. */
const std::vector<std::string> kRelays = {
    "QmXsqpSGJBw3c6nzQT4oiftb7ucmEr93tfi3QsjRLPDzjR", "QmUBEvo8jpbUmBmHoohRWos7oCbfjuvMiRUamViEsyBU57",
    "QmShU9imVAwranYipSPry9aZBT6QXQ6pCw8A3fYg4uzeSX", "QmQi7J6XJGvkhuqdsA1ZBWdKMhLVcq1iJkXANe1uao2Uuo"};
const std::string kSecret = "q3Vb0xM2cYp8N4dKe7TgWA";
constexpr int64_t kTimestamp = 1796342400000;

/** An address of exactly 256 bytes, its labels of `c` (LINK.md § The largest link). */
std::string LongestAddr(const char c) {
  return "/dns4/" + std::string(63, c) + "." + std::string(63, c) + "." + std::string(49, c) +
         ".example/udp/443/adp/2/p2p/" + kPeer;
}

std::vector<std::string> LongestAddrs() {
  return {LongestAddr('a'), LongestAddr('b'), LongestAddr('c'), LongestAddr('d')};
}

Value Strings(const std::vector<std::string>& items) {
  std::vector<Value> values;
  for (const std::string& item : items) {
    values.push_back(Value(item));
  }
  return pp::common::ArrayValue(std::move(values));
}

std::vector<std::string> StringsOf(const Object& row, const std::string& key) {
  std::vector<std::string> out;
  if (const Array* items = row.getArray(key)) {
    for (const Value& item : items->elements) {
      out.push_back(pp::common::asString(item).value_or(""));
    }
  }
  return out;
}

std::string Locator(const char* prefix, const std::string& json) {
  return std::string(prefix) + Base64UrlEncode(ByteVector(json.begin(), json.end()));
}

std::string FormName(const RelayLinkForm form) {
  return form == RelayLinkForm::kQr ? "qr" : "text";
}

RelayLinkForm FormOf(const Object& row) {
  return row.getString("form").value_or("text") == "qr" ? RelayLinkForm::kQr : RelayLinkForm::kText;
}

Object LinkFields(const NodeRelayLink& link) {
  Object out;
  out.set("peer_id", link.peer_id);
  out.set("relay_id", link.relay_id.ToString());
  out.set("relays", Strings(link.relays));
  out.set("addrs", Strings(link.addrs));
  return out;
}

Object CodeFields(const NodeClaimCode& code) {
  Object out;
  out.set("peer_id", code.peer_id);
  out.set("secret", code.secret);
  out.set("relays", Strings(code.relays));
  out.set("addrs", Strings(code.addrs));
  return out;
}

NodeRelayLink LinkOf(const Object& fields) {
  return NodeRelayLink{.peer_id = fields.getString("peer_id").value_or(""),
                       .relay_id = RelayId::Parse(fields.getString("relay_id").value_or("")).value_or(RelayId{}),
                       .addrs = StringsOf(fields, "addrs"),
                       .relays = StringsOf(fields, "relays")};
}

NodeClaimCode CodeOf(const Object& fields) {
  return NodeClaimCode{.peer_id = fields.getString("peer_id").value_or(""),
                       .secret = fields.getString("secret").value_or(""),
                       .addrs = StringsOf(fields, "addrs"),
                       .relays = StringsOf(fields, "relays")};
}

/** A read case: `text`, and the fields it reads to, or `refused`. */
Object Read(const std::string& name, const std::string& text, const std::optional<Object>& fields) {
  Object row;
  row.set("name", name);
  row.set("text", text);
  if (fields) {
    row.set("read", ObjectValue(*fields));
  } else {
    row.set("refused", true);
  }
  return row;
}

Object LinkRead(const std::string& name, const std::string& text) {
  const auto link = FindRelayLink(text);
  return Read(name, text, link ? std::optional<Object>(LinkFields(*link)) : std::nullopt);
}

Object CodeRead(const std::string& name, const std::string& text) {
  const auto code = FindNodeClaimCode(text);
  return Read(name, text, code ? std::optional<Object>(CodeFields(*code)) : std::nullopt);
}

/** A write case: the fields given, the form, and the text written. */
Object Write(const std::string& name, const Object& fields, const RelayLinkForm form, const std::string& text) {
  Object row;
  row.set("name", name);
  row.set("fields", ObjectValue(fields));
  row.set("form", FormName(form));
  row.set("text", text);
  return row;
}

Object LinkWrite(const std::string& name, const NodeRelayLink& link, const RelayLinkForm form) {
  return Write(name, LinkFields(link), form, EncodeRelayLink(link, form).value());
}

Object CodeWrite(const std::string& name, const NodeClaimCode& code, const RelayLinkForm form) {
  return Write(name, CodeFields(code), form, EncodeNodeClaimCode(code, form).value());
}

std::string TypedKeyB64() {
  const MlDsaKeyPair pair = MlDsa::GenerateKeyPairFromSeed(ByteVector(pp::crypto::kMlDsa65SeedBytes, 0x51)).value();
  return Base64Encode(TypedSigningPublicKey(pair.public_key).value());
}

Object ClaimSignBytes(const std::string& name, const pp::ExtArea& ext) {
  Object row;
  row.set("name", name);
  row.set("audience", kPeer);
  row.set("account_id", "account:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
  row.set("public_key_b64", TypedKeyB64());
  row.set("secret", kSecret);
  // The certificate is opaque to the signed bytes: any blob stands for it here.
  row.set("certificate_b64", Base64Encode(ByteVector{0x02, 0x00, 0x01, 0x02, 0x03}));
  row.set("timestamp", kTimestamp);
  WriteExtB64(row, ext);
  const ByteVector bytes =
      BuildRelayClaimSignBytes(kPeer, row.getString("account_id").value(), row.getString("public_key_b64").value(),
                               kSecret, row.getString("certificate_b64").value(), kTimestamp, ext);
  row.set("signed_bytes_hex", BytesToHex(bytes));
  return row;
}

Object BuildVectors() {
  const NodeRelayLink example{.peer_id = kPeer,
                              .relay_id = RelayId::Parse(kRelay).value(),
                              .addrs = {"/ip4/192.168.1.20/udp/4001/quic-v1/p2p/" + kPeer},
                              .relays = {}};
  const NodeRelayLink largest{
      .peer_id = kPeer, .relay_id = RelayId::Parse(kRelay).value(), .addrs = LongestAddrs(), .relays = kRelays};
  // A PeerId that is not one (a link does not check its form) long enough that every field at its maximum is over
  // 1536 bytes: the last address is left out.
  const std::string long_peer = "Qm" + std::string(215, 'z');
  NodeRelayLink fitted{
      .peer_id = long_peer, .relay_id = RelayId::Parse(kRelay).value(), .addrs = {}, .relays = kRelays};
  for (const char c : {'a', 'b', 'c', 'd'}) {
    fitted.addrs.push_back("/dns4/" + std::string(6, c) + ".example/udp/443/adp/2/p2p/" + long_peer);
  }

  const std::string link_head = R"({"peer_id":")" + kPeer + R"(","relay_id":")" + kRelay + R"(")";
  Array links;
  links.elements = {
      ObjectValue(LinkRead("LINK.md's example", EncodeRelayLink(example).value())),
      ObjectValue(LinkRead("LINK.md's largest link: every field at its maximum", EncodeRelayLink(largest).value())),
      ObjectValue(LinkRead("inside a chat line", "Add my relay: " + EncodeRelayLink(example).value() + ". Thanks!")),
      ObjectValue(LinkRead(
          "relays: not a PeerId, the node itself, a repeat and the fifth on dropped",
          Locator(kRelayLinkPrefix, link_head + R"(,"relays":["QmNotAPeerId",")" + kPeer + R"(",")" + kRelays[0] +
                                        R"(",")" + kRelays[0] + R"(",")" + kRelays[1] + R"(",")" + kRelays[2] +
                                        R"(",")" + kRelays[3] + R"(",")" + kRelays[1] + R"(",1]})"))),
      ObjectValue(LinkRead("relays not an array: none", Locator(kRelayLinkPrefix, link_head + R"(,"relays":"x"})"))),
      ObjectValue(LinkRead("unknown keys ignored; an address without /p2p/ gets it; another relay's dropped",
                           Locator(kRelayLinkPrefix, link_head +
                                                         R"(,"addrs":["/ip4/10.0.0.2/udp/4001/quic-v1",)"
                                                         R"("/ip4/10.0.0.3/tcp/1/p2p/)" +
                                                         kRelays[0] + R"("],"invite":{"x":1}})"))),
      ObjectValue(LinkRead("refused: no PeerId", Locator(kRelayLinkPrefix, R"({"relay_id":")" + kRelay + R"("})"))),
      ObjectValue(LinkRead("refused: not a relay id",
                           Locator(kRelayLinkPrefix, R"({"peer_id":")" + kPeer + R"(","relay_id":"QmNotARelayId"})"))),
      ObjectValue(LinkRead("refused: not a JSON object", Locator(kRelayLinkPrefix, "[1]"))),
      ObjectValue(LinkRead("refused: does not decode", std::string(kRelayLinkPrefix) + "!!!")),
      ObjectValue(LinkRead("refused: over 1536 bytes of JSON",
                           Locator(kRelayLinkPrefix, link_head + R"(,"pad":")" + std::string(1500, 'x') + R"("})"))),
      ObjectValue(LinkRead("refused: a claim code is not a link",
                           EncodeNodeClaimCode(NodeClaimCode{.peer_id = kPeer, .secret = kSecret}).value())),
  };

  Array link_writes;
  link_writes.elements = {
      ObjectValue(LinkWrite("LINK.md's example: no relays, written as before them", example, RelayLinkForm::kText)),
      ObjectValue(LinkWrite("LINK.md's largest link, text: all of it", largest, RelayLinkForm::kText)),
      ObjectValue(LinkWrite("LINK.md's largest link, QR: 2 relays, 2 addresses", largest, RelayLinkForm::kQr)),
      ObjectValue(
          LinkWrite("relays first; the last address left out to stay within 1536 bytes", fitted, RelayLinkForm::kText)),
  };

  const NodeClaimCode claim_example{
      .peer_id = kPeer, .secret = kSecret, .addrs = {"/ip4/192.168.1.20/udp/18517/adp/2/p2p/" + kPeer}, .relays = {}};
  const NodeClaimCode claim_largest{.peer_id = kPeer, .secret = kSecret, .addrs = LongestAddrs(), .relays = kRelays};
  const std::string code_head = R"({"peer_id":")" + kPeer + R"(")";
  Array claim_codes;
  claim_codes.elements = {
      ObjectValue(CodeRead("CLAIM.md's example", EncodeNodeClaimCode(claim_example).value())),
      ObjectValue(CodeRead("every field at its maximum", EncodeNodeClaimCode(claim_largest).value())),
      ObjectValue(CodeRead("unknown keys ignored",
                           Locator(kNodeClaimPrefix, code_head + R"(,"secret":")" + kSecret + R"(","later":true})"))),
      ObjectValue(CodeRead("refused: no secret", Locator(kNodeClaimPrefix, code_head + "}"))),
      ObjectValue(CodeRead(
          "refused: a secret of 15 bytes",
          Locator(kNodeClaimPrefix, code_head + R"(,"secret":")" + Base64UrlEncode(ByteVector(15, 7)) + R"("})"))),
      ObjectValue(CodeRead(
          "refused: a secret of 17 bytes",
          Locator(kNodeClaimPrefix, code_head + R"(,"secret":")" + Base64UrlEncode(ByteVector(17, 7)) + R"("})"))),
      ObjectValue(CodeRead("refused: a padded secret",
                           Locator(kNodeClaimPrefix, code_head + R"(,"secret":")" + kSecret + R"(=="})"))),
      ObjectValue(CodeRead("refused: no PeerId", Locator(kNodeClaimPrefix, R"({"secret":")" + kSecret + R"("})"))),
      ObjectValue(CodeRead("refused: not a JSON object", Locator(kNodeClaimPrefix, R"("x")"))),
      ObjectValue(CodeRead("refused: a link is not a claim code", EncodeRelayLink(example).value())),
  };

  Array claim_code_writes;
  claim_code_writes.elements = {
      ObjectValue(CodeWrite("CLAIM.md's example", claim_example, RelayLinkForm::kText)),
      ObjectValue(CodeWrite("every field at its maximum, text", claim_largest, RelayLinkForm::kText)),
      ObjectValue(
          CodeWrite("every field at its maximum, QR: 2 relays, 2 addresses", claim_largest, RelayLinkForm::kQr)),
  };

  Array claim_sign_bytes;
  claim_sign_bytes.elements = {
      ObjectValue(ClaimSignBytes("claim", pp::ExtArea{})),
      ObjectValue(ClaimSignBytes("claim with an extension entry",
                                 pp::ExtArea::FromEntries({{.type = 0x0042, .value = {0xca, 0xfe}}}).value())),
  };

  Object file;
  file.set("description",
           "pp-specs contracts/relay/LINK.md and CLAIM.md: texts read (`read`: the fields; `refused`), fields written "
           "(`form` text or qr), and the claim call's signed bytes. Written by pp-cpp-core's relay_link_vectors_test.");
  file.set("version", int64_t{1});
  file.set("links", pp::common::ArrayValue(std::move(links.elements)));
  file.set("link_writes", pp::common::ArrayValue(std::move(link_writes.elements)));
  file.set("claim_codes", pp::common::ArrayValue(std::move(claim_codes.elements)));
  file.set("claim_code_writes", pp::common::ArrayValue(std::move(claim_code_writes.elements)));
  file.set("claim_sign_bytes", pp::common::ArrayValue(std::move(claim_sign_bytes.elements)));
  return file;
}

const Array& Rows(const Object& file, const std::string& key) {
  static const Array kNone;
  const Array* rows = file.getArray(key);
  EXPECT_NE(rows, nullptr) << key;
  return rows != nullptr ? *rows : kNone;
}

void ExpectEveryCaseReadsAsItSays(const Object& file) {
  for (const Value& item : Rows(file, "links").elements) {
    const Object& row = *pp::common::asObject(item);
    const std::string name = row.getString("name").value_or("");
    const auto link = FindRelayLink(row.getString("text").value_or(""));
    if (const Object* read = row.getObject("read")) {
      ASSERT_TRUE(link) << name << ": " << link.error().message;
      EXPECT_EQ(*link, LinkOf(*read)) << name;
    } else {
      EXPECT_FALSE(link) << name;
    }
  }
  for (const Value& item : Rows(file, "link_writes").elements) {
    const Object& row = *pp::common::asObject(item);
    const auto text = EncodeRelayLink(LinkOf(*row.getObject("fields")), FormOf(row));
    ASSERT_TRUE(text) << row.getString("name").value_or("");
    EXPECT_EQ(*text, row.getString("text").value_or("")) << row.getString("name").value_or("");
  }
  for (const Value& item : Rows(file, "claim_codes").elements) {
    const Object& row = *pp::common::asObject(item);
    const std::string name = row.getString("name").value_or("");
    const auto code = FindNodeClaimCode(row.getString("text").value_or(""));
    if (const Object* read = row.getObject("read")) {
      ASSERT_TRUE(code) << name << ": " << code.error().message;
      EXPECT_EQ(*code, CodeOf(*read)) << name;
    } else {
      EXPECT_FALSE(code) << name;
    }
  }
  for (const Value& item : Rows(file, "claim_code_writes").elements) {
    const Object& row = *pp::common::asObject(item);
    const auto text = EncodeNodeClaimCode(CodeOf(*row.getObject("fields")), FormOf(row));
    ASSERT_TRUE(text) << row.getString("name").value_or("");
    EXPECT_EQ(*text, row.getString("text").value_or("")) << row.getString("name").value_or("");
  }
  for (const Value& item : Rows(file, "claim_sign_bytes").elements) {
    const Object& row = *pp::common::asObject(item);
    const auto ext = ReadExtB64(row);
    ASSERT_TRUE(ext);
    const ByteVector bytes = BuildRelayClaimSignBytes(
        row.getString("audience").value_or(""), row.getString("account_id").value_or(""),
        row.getString("public_key_b64").value_or(""), row.getString("secret").value_or(""),
        row.getString("certificate_b64").value_or(""), row.getIf<int64_t>("timestamp").value_or(0), *ext);
    EXPECT_EQ(BytesToHex(bytes), row.getString("signed_bytes_hex").value_or("")) << row.getString("name").value_or("");
  }
}

} // namespace

TEST(RelayLinkVectorsTest, EveryFreshCaseReadsAsItSays) {
  ExpectEveryCaseReadsAsItSays(BuildVectors());
}

TEST(RelayLinkVectorsTest, WriteAFreshFileWhenAsked) {
  if (!kFile.WriteRequested()) {
    GTEST_SKIP() << kFile.SkipReason();
  }
  ASSERT_TRUE(kFile.Write(BuildVectors()));
}

// Until pp-specs at the pinned tag has the file (it arrives with this format), the committed-file check skips.
TEST(RelayLinkVectorsTest, TheCommittedFileIsWhatTheBuildersMakeAndReadsAsItSays) {
  if (!std::filesystem::exists(kFile.committed_path())) {
    GTEST_SKIP() << "not in pp-specs at its pinned tag yet: " << kFile.committed_path();
  }
  const Object file = kFile.Read();
  EXPECT_EQ(kFile.ReadText(), VectorFile::Text(BuildVectors())) << kFile.RegenerateHint();
  ExpectEveryCaseReadsAsItSays(file);
}

} // namespace pp::core
