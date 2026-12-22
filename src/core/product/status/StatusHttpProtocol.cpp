#include "core/product/status/StatusHttpProtocol.h"

#include "common/ValueJson.h"
#include "common/metrics/MetricsRegistry.h"

#include <cctype>
#include <charconv>
#include <utility>

namespace pp::core {
namespace {

std::string ToLowerAscii(std::string_view in) {
  std::string out;
  out.reserve(in.size());
  for (unsigned char c : in) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string_view Trim(std::string_view s) {
  while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
    s.remove_prefix(1);
  }
  while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) {
    s.remove_suffix(1);
  }
  return s;
}

bool EqualsIgnoreCase(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
      return false;
    }
  }
  return true;
}

/** Constant-time (for equal-length inputs) — avoids leaking the token via a timing side channel. */
bool ConstantTimeEquals(std::string_view a, std::string_view b) {
  if (a.size() != b.size()) {
    return false;
  }
  unsigned char diff = 0;
  for (size_t i = 0; i < a.size(); ++i) {
    diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
  }
  return diff == 0;
}

bool AuthOk(const StatusHttpAuthConfig& auth, std::string_view authorization) {
  if (auth.bearer_token.empty()) {
    return true;
  }
  const std::string prefix = "Bearer ";
  if (authorization.size() < prefix.size() || !EqualsIgnoreCase(authorization.substr(0, prefix.size()), prefix)) {
    return false;
  }
  return ConstantTimeEquals(authorization.substr(prefix.size()), auth.bearer_token);
}

StatusHttpResponse ErrorResponse(int code, const char* error) {
  Object body;
  body.set("error", error);
  return StatusHttpJson(code, body);
}

bool IsJsonContentType(std::string_view value) {
  const auto semi = value.find(';');
  return EqualsIgnoreCase(Trim(value.substr(0, semi)), "application/json");
}

/** Host header naming loopback (any port); rejects DNS-rebound names. */
bool IsLoopbackHostHeader(std::string_view host) {
  if (host.empty()) {
    return false;
  }
  const auto colon = host.front() == '[' ? host.find(':', host.find(']')) : host.rfind(':');
  return IsLoopbackStatusBindHost(host.substr(0, colon)) || EqualsIgnoreCase(host.substr(0, colon), "[::1]");
}

const StatusHttpRoute* FindRoute(const StatusHttpHost& host, std::string_view method, std::string_view path) {
  for (const StatusHttpRoute& route : host.routes) {
    if (route.method == method && route.path == path && route.answer) {
      return &route;
    }
  }
  return nullptr;
}

} // namespace

StatusHttpResponse StatusHttpJson(int code, const Object& body) {
  StatusHttpResponse r;
  r.status_code = code;
  r.content_type = "application/json";
  r.body = DumpJson(body);
  return r;
}

StatusHttpResponse StatusHttpInternalError() {
  return ErrorResponse(500, "internal_error");
}

std::optional<StatusHttpBind> ParseStatusHttpBind(std::string_view spec) {
  const auto trimmed = Trim(spec);
  if (trimmed.empty()) {
    return std::nullopt;
  }

  StatusHttpBind bind;
  std::string_view host_port = trimmed;

  if (!host_port.empty() && host_port.front() == '[') {
    const auto close = host_port.find(']');
    if (close == std::string_view::npos) {
      return std::nullopt;
    }
    bind.host = std::string(host_port.substr(1, close - 1));
    host_port.remove_prefix(close + 1);
    if (host_port.empty() || host_port.front() != ':') {
      return std::nullopt;
    }
    host_port.remove_prefix(1);
  } else {
    const auto colon = host_port.rfind(':');
    if (colon == std::string_view::npos) {
      // Bare port
      uint16_t port = 0;
      const auto* begin = host_port.data();
      const auto* end = host_port.data() + host_port.size();
      if (std::from_chars(begin, end, port).ec != std::errc{} || port == 0) {
        return std::nullopt;
      }
      bind.host = kDefaultStatusHttpBindHost;
      bind.port = port;
      return bind;
    }
    bind.host = std::string(host_port.substr(0, colon));
    host_port.remove_prefix(colon + 1);
  }

  if (bind.host.empty() || host_port.empty()) {
    return std::nullopt;
  }
  uint16_t port = 0;
  const auto* begin = host_port.data();
  const auto* end = host_port.data() + host_port.size();
  if (std::from_chars(begin, end, port).ec != std::errc{} || port == 0) {
    return std::nullopt;
  }
  bind.port = port;
  return bind;
}

bool IsLoopbackStatusBindHost(std::string_view host) {
  const std::string lower = ToLowerAscii(Trim(host));
  return lower == "127.0.0.1" || lower == "::1" || lower == "localhost";
}

std::vector<StatusHttpRoute> StatusHttpRoutesFor(const StatusHttpBind& bind, std::vector<StatusHttpRoute> routes) {
  if (IsLoopbackStatusBindHost(bind.host)) {
    return routes;
  }
  std::vector<StatusHttpRoute> served;
  for (StatusHttpRoute& route : routes) {
    if (route.method != "POST") { // a reachable port must not steer the host
      served.push_back(std::move(route));
    }
  }
  return served;
}

StatusHttpResponse HandleStatusHttpRequest(const StatusHttpRequest& request, const StatusHttpAuthConfig& auth,
                                           const StatusHttpHost& host) {
  if (!AuthOk(auth, request.authorization)) {
    return ErrorResponse(401, "unauthorized");
  }
  if (request.method == "POST") {
    if (const StatusHttpRoute* route = FindRoute(host, "POST", request.path)) {
      // A browser can fire a simple cross-site POST or rebind DNS to us: refuse anything not from a local client.
      if (request.has_origin || !IsLoopbackHostHeader(request.host)) {
        return ErrorResponse(403, "forbidden");
      }
      if (!IsJsonContentType(request.content_type)) {
        return ErrorResponse(415, "content_type_must_be_application_json");
      }
      return route->answer(request);
    }
  }
  if (request.method != "GET" && request.method != "HEAD") {
    return ErrorResponse(405, "method_not_allowed");
  }

  if (request.path == "/metrics") {
    // Operator scrape: Prometheus text.
    StatusHttpResponse r;
    r.status_code = 200;
    r.content_type = "text/plain; version=0.0.4; charset=utf-8";
    try {
      r.body = MetricsRegistry::Global().RenderPrometheus(); // runs every collector
    } catch (...) {
      return StatusHttpInternalError(); // a failed scrape must not take the host down
    }
    return r;
  }

  if (request.path == "/healthz") {
    if (host.health) {
      return StatusHttpJson(200, host.health());
    }
    Object body;
    body.set("ok", true);
    return StatusHttpJson(200, body);
  }

  if (request.path == "/status") {
    return StatusHttpJson(200, host.status ? host.status() : Object{});
  }

  if (const StatusHttpRoute* route = FindRoute(host, "GET", request.path)) {
    return route->answer(request);
  }

  return ErrorResponse(404, "not_found");
}

} // namespace pp::core
