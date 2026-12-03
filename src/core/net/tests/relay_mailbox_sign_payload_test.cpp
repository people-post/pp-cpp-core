#include "core/base/testing/VectorFile.h"
#include "core/crypto/SignedBytes.h"
#include "core/net/RelayMailboxSignPayload.h"

#include <gtest/gtest.h>

#include <cstdio>
#include <set>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using pp::common::Array;
using pp::common::Object;
using test::VectorFile;

const VectorFile kVectors{PP_RELAY_SIGN_VECTORS_PATH, "PP_WRITE_RELAY_SIGN_VECTORS"};

std::string Hex(const std::vector<uint8_t>& bytes) {
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const uint8_t b : bytes) {
    char pair[3];
    std::snprintf(pair, sizeof(pair), "%02x", b);
    out += pair;
  }
  return out;
}

/** The mailbox's bytes for a vector call's body, as a relay rebuilds them to check its signature. */
std::vector<uint8_t> MailboxBytesOf(const int64_t op, const Object& body) {
  const std::string audience = body.getString("audience").value_or("");
  const int64_t timestamp = body.getIf<int64_t>("timestamp").value_or(0);
  auto ext = ReadExtB64(body);
  EXPECT_TRUE(ext.isOk());
  const pp::ExtArea area = ext.isOk() ? ext.value() : pp::ExtArea{};
  const auto text = [&](const char* key) { return body.getString(key).value_or(""); };
  switch (op) {
    case 0:
      return BuildMailboxSendSignBytes(audience, text("sender_account_id"), text("recipient_account_id"),
                                       text("stream_id"), body.getNonNegInt("index_key").value_or(0), timestamp, area);
    case 1:
      return BuildMailboxPollSignBytes(audience, text("requester_account_id"), text("cursor"), timestamp, area);
    case 2: {
      MailboxStreamHistoryFields fields;
      fields.requester_account_id = text("requester_account_id");
      fields.sender_account_id = text("sender_account_id");
      fields.stream_id = text("stream_id");
      fields.min_index_key = body.getNonNegInt("min_index_key");
      fields.max_index_key = body.getNonNegInt("max_index_key");
      fields.limit = body.getNonNegInt("limit").value_or(0);
      fields.descending = text("order") == "desc";
      return BuildMailboxStreamHistorySignBytes(audience, fields, timestamp, area);
    }
    case 5:
      return BuildMailboxAckSignBytes(audience, text("requester_account_id"), text("cursor"), timestamp, area);
    case 6:
      return BuildMailboxClearSignBytes(audience, text("requester_account_id"), text("before_created_at"), timestamp,
                                        area);
    default:
      ADD_FAILURE() << "not a mailbox op: " << op;
      return {};
  }
}

} // namespace

// pp-specs relay_sign_vectors.json: every accepted mailbox call's body rebuilds, from plain fields, exactly the bytes
// its signature covers (the relay's half of the check; the refusals are the relay's tests).
TEST(RelayMailboxSignPayloadTest, EveryAcceptedMailboxCallRebuildsItsSignedBytes) {
  const Object vectors = kVectors.Read();
  const auto* calls = vectors.getArray("calls");
  ASSERT_NE(calls, nullptr);
  std::set<int64_t> ops_seen;
  for (const auto& value : calls->elements) {
    const Object* call = pp::common::asObject(value);
    ASSERT_NE(call, nullptr);
    if (call->getString("domain").value_or("") != "pp-browser:relay-api") {
      continue;
    }
    const int64_t op = call->getIf<int64_t>("op").value_or(-1);
    const Object* expect = call->getObject("expect");
    if ((op != 0 && op != 1 && op != 2 && op != 5 && op != 6) || expect == nullptr ||
        expect->getString("a").value_or("") != "ok") {
      continue;
    }
    const Object* body = call->getObject("body");
    ASSERT_NE(body, nullptr);
    EXPECT_EQ(Hex(MailboxBytesOf(op, *body)), call->getString("sign_bytes_hex").value_or(""))
        << call->getString("name").value_or("");
    ops_seen.insert(op);
  }
  EXPECT_EQ(ops_seen, (std::set<int64_t>{0, 1, 2, 5, 6})) << "every mailbox op has a vector";
}

TEST(RelayMailboxSignPayloadTest, HistoryBoundsAreFlaggedAndOrderIsAByte) {
  MailboxStreamHistoryFields fields{"account:r", "account:s", "stream", std::nullopt, std::nullopt, 10, false};
  const auto none = BuildMailboxStreamHistorySignBytes("QmRelay", fields, 1);
  fields.max_index_key = 9;
  const auto max_only = BuildMailboxStreamHistorySignBytes("QmRelay", fields, 1);
  fields.descending = true;
  const auto max_desc = BuildMailboxStreamHistorySignBytes("QmRelay", fields, 1);
  // A bound adds its u64 after the flags; the order is the last byte before the area (u64 0, empty).
  EXPECT_EQ(max_only.size(), none.size() + 8);
  EXPECT_EQ(max_only[max_only.size() - 9], 0);
  EXPECT_EQ(max_desc[max_desc.size() - 9], 1);
  EXPECT_TRUE(BuildMailboxPollSignBytes("", "account:r", "", 1).empty()) << "no audience, no bytes";
}

} // namespace pp::core
