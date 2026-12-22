#include "core/payment/codec/PayRequest.h"

#include "core/payment/codec/PayReference.h"
#include "core/payment/codec/internal/Base64Url.h"

#include "common/ValueJson.h"

#include <algorithm>
#include <limits>
#include <utility>

namespace pp::core {

namespace {

using pp::common::Object;

PayRequestRead Malformed(std::string reason) {
  return PayRequestRead{.verdict = PayRequestVerdict::kMalformed, .reason = std::move(reason)};
}

bool IsSpace(const char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

std::string_view Trimmed(std::string_view text) {
  while (!text.empty() && IsSpace(text.front())) {
    text.remove_prefix(1);
  }
  while (!text.empty() && IsSpace(text.back())) {
    text.remove_suffix(1);
  }
  return text;
}

std::optional<uint64_t> DecimalField(const Object& json, const std::string& key) {
  const std::optional<std::string> text = json.getString(key);
  return text ? ReadPayDecimal(*text) : std::nullopt;
}

} // namespace

std::optional<uint64_t> ReadPayDecimal(const std::string_view text) {
  if (text.empty() || (text.size() > 1 && text.front() == '0')) {
    return std::nullopt;
  }
  constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
  uint64_t value = 0;
  for (const char c : text) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    const auto digit = static_cast<uint64_t>(c - '0');
    if (value > (kMax - digit) / 10) {
      return std::nullopt;
    }
    value = value * 10 + digit;
  }
  return value;
}

std::string PayDecimal(const uint64_t value) {
  return std::to_string(value);
}

bool IsPayNetworkId(const std::string_view network) {
  return !network.empty() && network.size() <= kMaxPayNetworkIdBytes &&
         std::none_of(network.begin(), network.end(), [](const char c) {
           const auto u = static_cast<unsigned char>(c);
           return u < 0x20 || u == 0x7F;
         });
}

Object PayRequestToJson(const PayRequest& request) {
  Object json;
  json.set("network", request.network);
  json.set("pay_to", PayDecimal(request.pay_to));
  json.set("amount", PayDecimal(request.amount));
  json.set("reference", request.reference);
  json.set("expires_at", request.expires_at);
  return json;
}

std::string PayRequestText(const PayRequest& request) {
  const std::string json = pp::common::DumpJson(PayRequestToJson(request));
  if (json.size() > kMaxPayRequestJsonBytes) {
    return {}; // PAYMENT.md § The payment request, its length: a writer never writes a longer one
  }
  return std::string(kPayRequestPrefix) + internal::Base64UrlEncodeUnpadded(json);
}

PayRequestRead ReadPayRequest(const std::string_view text, const std::vector<std::string>& held_networks) {
  const std::string_view trimmed = Trimmed(text);
  if (!trimmed.starts_with(kPayRequestPrefix)) {
    return Malformed("not a pp-pay-v1: request");
  }
  if (trimmed.size() - kPayRequestPrefix.size() > kMaxPayRequestTextChars) {
    // PAYMENT.md § The payment request, its length: refused before it is decoded.
    return Malformed("the request is longer than a payment request may be");
  }
  const auto bytes = internal::Base64UrlDecodeUnpadded(trimmed.substr(kPayRequestPrefix.size()));
  if (!bytes) {
    return Malformed("the request is not unpadded base64url");
  }
  const std::optional<Object> json = pp::common::TryParseObject(std::string(bytes->begin(), bytes->end()));
  if (!json) {
    return Malformed("the request is not a JSON object");
  }
  PayRequest request;
  request.network = json->getString("network").value_or("");
  const std::optional<uint64_t> pay_to = DecimalField(*json, "pay_to");
  const std::optional<uint64_t> amount = DecimalField(*json, "amount");
  request.reference = json->getString("reference").value_or("");
  const std::optional<int64_t> expires_at = json->getIf<int64_t>("expires_at");
  if (!IsPayNetworkId(request.network) || !pay_to || !amount || *amount == 0 || !IsPayReference(request.reference) ||
      !expires_at || *expires_at <= 0) {
    return Malformed("the request's fields are malformed");
  }
  request.pay_to = *pay_to;
  request.amount = *amount;
  request.expires_at = *expires_at;
  if (std::find(held_networks.begin(), held_networks.end(), request.network) == held_networks.end()) {
    return PayRequestRead{.verdict = PayRequestVerdict::kNetworkNotHeld,
                          .request = std::move(request),
                          .reason = "no pinned network card for this network"};
  }
  return PayRequestRead{.verdict = PayRequestVerdict::kAccepted, .request = std::move(request)};
}

int64_t PayTransferValidUntilS(const PayRequest& request, const int64_t window_start_s, const int64_t max_window_s) {
  const int64_t by_quote = request.expires_at / 1000; // expires_at > 0: division floors
  const int64_t by_network = window_start_s > std::numeric_limits<int64_t>::max() - max_window_s
                                 ? std::numeric_limits<int64_t>::max()
                                 : window_start_s + max_window_s;
  return std::min(by_quote, by_network);
}

} // namespace pp::core
