// Fuzz target (pp-specs cpp-source-layout CS027; docs/FUZZ.md): a request to the status server from anyone who reaches
// its port (HandleStatusHttpRequest: the token, the method, the routes and their guards). The server's HTTP layer fills
// the request; here the input does, one field per line: method, path, query, Authorization, Content-Type, Host,
// Origin (a line starting with `+` is an Origin header holding the rest, any other is none), the client's address,
// then the body (the rest).

#include "core/product/status/StatusHttpProtocol.h"

#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

namespace {

std::string_view NextLine(std::string_view& rest) {
  const size_t end = rest.find('\n');
  const std::string_view line = rest.substr(0, end);
  rest = end == std::string_view::npos ? std::string_view{} : rest.substr(end + 1);
  return line;
}

bool HasToken(std::string_view authorization) {
  constexpr std::string_view kScheme = "bearer ";
  if (authorization.size() < kScheme.size()) {
    return false;
  }
  for (size_t i = 0; i < kScheme.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(authorization[i])) != kScheme[i]) {
      return false;
    }
  }
  return authorization.substr(kScheme.size()) == "fuzz-token";
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  using namespace pp::core;
  std::string_view rest(reinterpret_cast<const char*>(data), size);

  StatusHttpRequest request;
  request.method = NextLine(rest);
  request.path = NextLine(rest);
  request.query = NextLine(rest);
  request.authorization = NextLine(rest);
  request.content_type = NextLine(rest);
  request.host = NextLine(rest);
  const std::string_view origin = NextLine(rest);
  request.has_origin = !origin.empty() && origin.front() == '+';
  request.origin = request.has_origin ? origin.substr(1) : std::string_view{};
  request.remote_addr = NextLine(rest);
  request.body = rest.substr(0, 1024); // the server's cap

  StatusHttpAuthConfig auth;
  auth.bearer_token = "fuzz-token";
  StatusHttpHost host;
  host.status = [] {
    pp::common::Object status;
    status.set("ok", true);
    return status;
  };
  StatusHttpRoute get_route{"GET", "/info", [](const StatusHttpRequest& r) {
                              pp::common::Object body;
                              body.set("query", r.query);
                              return StatusHttpJson(200, body);
                            }};
  StatusHttpRoute post_route{"POST", "/control/state", [](const StatusHttpRequest& r) {
                               pp::common::Object body;
                               body.set("bytes", static_cast<int64_t>(r.body.size()));
                               return StatusHttpJson(200, body);
                             }};
  host.routes = StatusHttpRoutesFor(StatusHttpBind{}, {get_route, post_route});

  const StatusHttpResponse response = HandleStatusHttpRequest(request, auth, host);
  if (response.status_code < 100 || response.status_code > 599) {
    std::abort();
  }
  // Nothing is answered without the token (the scheme's name in any case, as HTTP has it).
  if (response.status_code == 200 && !HasToken(request.authorization)) {
    std::abort();
  }
  return 0;
}
