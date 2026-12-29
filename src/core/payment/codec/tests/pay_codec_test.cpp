// The payment's text codecs (pp-specs contracts/relay/PAYMENT.md § The reference, § The payment request). The
// committed cases are node_relay_vectors.json's (core/net/tests/node_relay_vectors_test.cpp); these pin the edges.

#include "core/base/Gcc12FalseWarnings.h"
#include "core/payment/codec/PayReference.h"
#include "core/payment/codec/PayRequest.h"
#include "core/payment/codec/internal/Base64Url.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using internal::Base64UrlDecodeUnpadded;
using internal::Base64UrlEncodeUnpadded;

PayReferenceBytes Counting() {
  PayReferenceBytes bytes{};
  for (size_t i = 0; i < bytes.size(); ++i) {
    bytes[i] = static_cast<uint8_t>(i);
  }
  return bytes;
}

PayRequest Request() {
  return PayRequest{.network = "pp-testnet",
                    .pay_to = 1042,
                    .amount = 2500000,
                    .reference = PayReferenceText(Counting()),
                    .expires_at = 1796256000000};
}

std::string TextOfJson(const std::string& json) {
  return std::string(kPayRequestPrefix) + Base64UrlEncodeUnpadded(json);
}

TEST(PayBase64UrlTest, RoundTripsEveryLength) {
  std::string bytes;
  for (int n = 0; n < 40; ++n) {
    const std::string text = Base64UrlEncodeUnpadded(bytes);
    EXPECT_EQ(text.find('='), std::string::npos);
    const auto back = Base64UrlDecodeUnpadded(text);
    ASSERT_TRUE(back.has_value()) << n;
    EXPECT_EQ(std::string(back->begin(), back->end()), bytes);
    bytes.push_back(static_cast<char>(0xF0 + (n % 16)));
  }
  EXPECT_EQ(Base64UrlEncodeUnpadded(std::string("\xfb\xff", 2)), "-_8");
}

TEST(PayBase64UrlTest, RefusesAnythingButTheCanonicalText) {
  EXPECT_FALSE(Base64UrlDecodeUnpadded("AA=="));  // padding
  EXPECT_FALSE(Base64UrlDecodeUnpadded("A"));     // a length of 1 mod 4
  EXPECT_FALSE(Base64UrlDecodeUnpadded("+/8"));   // standard alphabet
  EXPECT_FALSE(Base64UrlDecodeUnpadded("AB"));    // unused bits set: "AA" is the text of 00
  EXPECT_FALSE(Base64UrlDecodeUnpadded("AAB"));   // the same with two bytes
  EXPECT_FALSE(Base64UrlDecodeUnpadded("AA AA")); // a space
  EXPECT_TRUE(Base64UrlDecodeUnpadded("AA"));
  EXPECT_TRUE(Base64UrlDecodeUnpadded(""));
}

TEST(PayReferenceTest, IsThePrefixAnd22Characters) {
  const std::string text = PayReferenceText(Counting());
  EXPECT_EQ(text, "pp-pay/1:AAECAwQFBgcICQoLDA0ODw");
  EXPECT_EQ(text.size(), kPayReferenceSize);
  EXPECT_EQ(ReadPayReference(text), Counting());
}

TEST(PayReferenceTest, RefusesAnythingElse) {
  const std::string text = PayReferenceText(Counting());
  EXPECT_FALSE(ReadPayReference(""));
  EXPECT_FALSE(ReadPayReference(text + " "));
  EXPECT_FALSE(ReadPayReference(" " + text));
  EXPECT_FALSE(ReadPayReference("pp-pay/2:AAECAwQFBgcICQoLDA0ODw"));
  EXPECT_FALSE(ReadPayReference("PP-PAY/1:AAECAwQFBgcICQoLDA0ODw"));
  EXPECT_FALSE(ReadPayReference("pp-pay/1:AAECAwQFBgcICQoLDA0ODx")); // unused bits set
  EXPECT_FALSE(ReadPayReference("pp-pay/1:AAECAwQFBgcICQoLDA0O"));   // 15 bytes
  EXPECT_FALSE(ReadPayReference("pp-pay/1:AAECAwQFBgcICQoLDA0ODw=="));
}

TEST(PayDecimalTest, ReadsCanonicalU64Only) {
  EXPECT_EQ(ReadPayDecimal("0"), 0U);
  EXPECT_EQ(ReadPayDecimal("18446744073709551615"), std::numeric_limits<uint64_t>::max());
  EXPECT_FALSE(ReadPayDecimal("18446744073709551616"));
  EXPECT_FALSE(ReadPayDecimal(""));
  EXPECT_FALSE(ReadPayDecimal("01"));
  EXPECT_FALSE(ReadPayDecimal("-1"));
  EXPECT_FALSE(ReadPayDecimal("+1"));
  EXPECT_FALSE(ReadPayDecimal("1.0"));
  EXPECT_FALSE(ReadPayDecimal("1e3"));
  EXPECT_FALSE(ReadPayDecimal(" 1"));
  EXPECT_EQ(PayDecimal(std::numeric_limits<uint64_t>::max()), "18446744073709551615");
}

TEST(PayRequestTest, RoundTripsThroughItsText) {
  const std::string text = PayRequestText(Request());
  EXPECT_TRUE(text.starts_with("pp-pay-v1:"));
  const PayRequestRead read = ReadPayRequest(text, {"other", "pp-testnet"});
  ASSERT_TRUE(read.accepted()) << read.reason;
  EXPECT_EQ(read.request, Request());
  EXPECT_TRUE(ReadPayRequest("  " + text + "\r\n", {"pp-testnet"}).accepted());
}

TEST(PayRequestTest, WritesTheContractsFields) {
  EXPECT_EQ(
      pp::common::DumpJson(PayRequestToJson(Request())),
      R"({"network":"pp-testnet","pay_to":"1042","amount":"2500000","reference":"pp-pay/1:AAECAwQFBgcICQoLDA0ODw",)"
      R"("expires_at":1796256000000})");
}

TEST(PayRequestTest, IgnoresUnknownKeys) {
  const std::string json = R"({"later":{"x":1},"network":"pp-testnet","pay_to":"1042","amount":"2500000",)"
                           R"("reference":"pp-pay/1:AAECAwQFBgcICQoLDA0ODw","expires_at":1796256000000,"memo":"hi"})";
  const PayRequestRead read = ReadPayRequest(TextOfJson(json), {"pp-testnet"});
  ASSERT_TRUE(read.accepted()) << read.reason;
  EXPECT_EQ(read.request, Request());
}

TEST(PayRequestTest, RefusesANetworkTheWalletDoesNotHold) {
  const PayRequestRead read = ReadPayRequest(PayRequestText(Request()), {"pp-mainnet"});
  EXPECT_EQ(read.verdict, PayRequestVerdict::kNetworkNotHeld);
  EXPECT_EQ(read.request.network, "pp-testnet");
  EXPECT_EQ(ReadPayRequest(PayRequestText(Request()), {}).verdict, PayRequestVerdict::kNetworkNotHeld);
}

TEST(PayRequestTest, RefusesMalformedRequests) {
  const std::vector<std::string> held = {"pp-testnet"};
  auto with = [](const std::string& key, const std::string& value_json) {
    pp::common::Object json = PayRequestToJson(Request());
    json.set(key, pp::common::ParseValue(value_json).value());
    return std::string(kPayRequestPrefix) + Base64UrlEncodeUnpadded(pp::common::DumpJson(json));
  };
  auto without = [](const std::string& key) {
    pp::common::Object json = PayRequestToJson(Request());
    json.erase(key);
    return std::string(kPayRequestPrefix) + Base64UrlEncodeUnpadded(pp::common::DumpJson(json));
  };
  // GCC 12: a string literal + std::string (GCC 13 does not warn)
  PP_CORE_GCC12_FALSE_WARNING_BEGIN("-Wrestrict")
  const std::vector<std::string> bad = {
      "",
      "pp-pay-v2:" + PayRequestText(Request()).substr(kPayRequestPrefix.size()),
      PayRequestText(Request()) + "=",
      TextOfJson("[1]"),
      TextOfJson("not json"),
      with("amount", R"("0")"),
      with("amount", "2500000"),
      with("amount", R"("02500000")"),
      with("amount", R"("18446744073709551616")"),
      with("pay_to", "1042"),
      with("pay_to", R"("-1")"),
      with("network", R"("")"),
      with("network", R"("pp\u0001net")"),
      with("network", "\"" + std::string(kMaxPayNetworkIdBytes + 1, 'n') + "\""),
      with("reference", R"("pp-pay/1:AAECAwQFBgcICQoLDA0O")"),
      with("expires_at", "0"),
      with("expires_at", R"("1796256000000")"),
      without("network"),
      without("pay_to"),
      without("amount"),
      without("reference"),
      without("expires_at"),
  };
  PP_CORE_GCC12_FALSE_WARNING_END
  for (const std::string& text : bad) {
    EXPECT_EQ(ReadPayRequest(text, held).verdict, PayRequestVerdict::kMalformed) << text;
  }
  // GCC 12: a string literal + std::string (GCC 13 does not warn)
  PP_CORE_GCC12_FALSE_WARNING_BEGIN("-Wrestrict")
  EXPECT_TRUE(ReadPayRequest(with("network", "\"" + std::string(kMaxPayNetworkIdBytes, 'n') + "\""),
                             {std::string(kMaxPayNetworkIdBytes, 'n')})
                  .accepted());
  PP_CORE_GCC12_FALSE_WARNING_END
}

// PAYMENT.md § The payment request, its length: the JSON is at most 1536 bytes, so the text at most 2048 characters
// after the prefix; a writer never writes a longer one and a reader refuses one before it decodes it.
TEST(PayRequestTest, IsAtMost1536BytesOfJson) {
  auto json_of_size = [](const size_t size) {
    pp::common::Object json = PayRequestToJson(Request());
    const size_t bare = pp::common::DumpJson(json).size() + std::string(R"(,"pad":"")").size();
    json.set("pad", pp::common::Value(std::string(size - bare, 'p')));
    const std::string dumped = pp::common::DumpJson(json);
    EXPECT_EQ(dumped.size(), size);
    return dumped;
  };
  const std::string longest = TextOfJson(json_of_size(kMaxPayRequestJsonBytes));
  EXPECT_EQ(longest.size() - kPayRequestPrefix.size(), kMaxPayRequestTextChars);
  EXPECT_TRUE(ReadPayRequest(longest, {"pp-testnet"}).accepted());
  EXPECT_EQ(ReadPayRequest(TextOfJson(json_of_size(kMaxPayRequestJsonBytes + 1)), {"pp-testnet"}).verdict,
            PayRequestVerdict::kMalformed);

  // Refused for its length before it is decoded: not base64url, yet the length is what is said.
  const PayRequestRead too_long =
      ReadPayRequest(std::string(kPayRequestPrefix) + std::string(kMaxPayRequestTextChars + 1, '!'), {"pp-testnet"});
  EXPECT_EQ(too_long.verdict, PayRequestVerdict::kMalformed);
  EXPECT_EQ(too_long.reason, "the request is longer than a payment request may be");
  EXPECT_NE(
      ReadPayRequest(std::string(kPayRequestPrefix) + std::string(kMaxPayRequestTextChars, '!'), {"pp-testnet"}).reason,
      too_long.reason);
  EXPECT_EQ(ReadPayRequest("  " + std::string(kPayRequestPrefix) + std::string(kMaxPayRequestTextChars, '!') + "\r\n",
                           {"pp-testnet"})
                .verdict,
            PayRequestVerdict::kMalformed)
      << "the paste's spaces do not count";

  PayRequest longest_network = Request();
  longest_network.network = std::string(kMaxPayNetworkIdBytes, 'n');
  EXPECT_FALSE(PayRequestText(longest_network).empty()) << "every request a reader takes fits";
  PayRequest unfit = Request();
  unfit.network = std::string(kMaxPayRequestJsonBytes, 'n');
  EXPECT_EQ(PayRequestText(unfit), "") << "never written";
}

TEST(PayRequestTest, TheTransfersValidityEndsByTheQuotesEnd) {
  PayRequest request = Request();
  request.expires_at = 1796256000999; // floors to ...000
  EXPECT_EQ(PayTransferValidUntilS(request, 1796250000, 86400), 1796256000);
  EXPECT_EQ(PayTransferValidUntilS(request, 1796160000, 86400), 1796246400); // the network's maximum first
  EXPECT_EQ(PayTransferValidUntilS(request, 1796250000, std::numeric_limits<int64_t>::max()), 1796256000);
}

} // namespace
} // namespace pp::core
