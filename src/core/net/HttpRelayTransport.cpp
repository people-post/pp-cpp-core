#include "core/net/HttpRelayTransport.h"

#include "core/error/AppError.h"
#include "core/tls/RelayClientHeader.h"
#include "core/net/HttpClient.h"
#include "core/net/RelayStore.h"

#include <array>
#include <utility>

namespace pp::core {

namespace {

struct RelayPath {
  std::string_view op;
  std::string_view path;
};

constexpr std::array kPaths = {
    RelayPath{relay_op::kSend, "/v1/messages"},
    RelayPath{relay_op::kPollInbox, "/v1/inbox/poll"},
    RelayPath{relay_op::kAckInbox, "/v1/inbox/ack"},
    RelayPath{relay_op::kClearInbox, "/v1/inbox/clear"},
    RelayPath{relay_op::kStreamHistory, "/v1/streams/messages/query"},
    RelayPath{relay_op::kRegisterStart, "/v1/register/start"},
    RelayPath{relay_op::kRegister, "/v1/register/finish"},
    RelayPath{relay_op::kProfile, "/v1/profile/nickname"},
    RelayPath{relay_op::kRevoke, "/v1/register/revoke"},
    RelayPath{relay_op::kReceipt, "/v1/receipts/renew"},
    RelayPath{relay_op::kReceiptRevoke, "/v1/receipts/revoke"},
    RelayPath{relay_op::kStoreHold, "/v1/store/hold"},
    RelayPath{relay_op::kStoreRelease, "/v1/store/release"},
    RelayPath{relay_op::kStoreList, "/v1/store/list"},
    RelayPath{relay_op::kStoreReport, "/v1/store/report"},
};

} // namespace

HttpRelayTransport::HttpRelayTransport(std::string base_url, const bool public_only)
    : base_url_(std::move(base_url)), public_only_(public_only) {}

Roe<RelayAnswer> HttpRelayTransport::Call(const std::string_view op, const Object& body) {
  if (base_url_.empty()) {
    return AppError::Config(Err::Config::MissingKey, "Relay base_url not configured");
  }
  std::string_view path;
  for (const RelayPath& known : kPaths) {
    if (known.op == op) {
      path = known.path;
    }
  }
  if (path.empty()) {
    return Error("Relay call over HTTPS: no path for op " + std::string(op));
  }
  // Poll-specific fail-fast (serialized polls on cellular; global 30s starved Accept/MediaKey). A revoke is on
  // the way into a profile reset: a stuck network must not hold the UI for long. The rest keep the default. Not an
  // env knob.
  constexpr HttpTimeout kShortTimeout{.total_s = 10, .connect_s = 5};
  const bool short_timeout = op == relay_op::kPollInbox || op == relay_op::kRevoke;
  const auto response = HttpClient::Post(
      base_url_ + std::string(path), DumpJson(body), WithRelayClientHeader({{"Content-Type", "application/json"}}),
      kMaxHttpClientBodyBytes, short_timeout ? kShortTimeout : HttpTimeout{}, public_only_);
  if (!response) {
    return response.error();
  }
  return RelayAnswer{.status = response.value().status_code, .body = response.value().body};
}

} // namespace pp::core
