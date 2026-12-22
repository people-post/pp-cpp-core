#pragma once

#include "core/types/CommonNames.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core {

/** The status server's default bind host: loopback (an operator exposes it on purpose). */
inline constexpr const char* kDefaultStatusHttpBindHost = "127.0.0.1";

/** Where the status server listens: a numeric host, and a port (0: any free one, see StatusHttpServer). */
struct StatusHttpBind {
  std::string host = kDefaultStatusHttpBindHost;
  uint16_t port = 0;
};

/**
 * Parse `host:port` (IPv4 or hostname). Empty string → disabled (nullopt).
 * Bare port (`18518`) means 127.0.0.1:port. `[::1]:port` supported for IPv6 loopback.
 */
std::optional<StatusHttpBind> ParseStatusHttpBind(std::string_view spec);

/** True for 127.0.0.1, ::1, localhost (case-insensitive). */
bool IsLoopbackStatusBindHost(std::string_view host);

struct StatusHttpAuthConfig {
  /** Empty = no auth required. */
  std::string bearer_token;
};

struct StatusHttpResponse {
  int status_code = 200;
  std::string content_type = "application/json";
  std::string body;
};

/** A request as the handler reads it (the server fills it from what arrived). */
struct StatusHttpRequest {
  std::string method;
  std::string path;
  /** After `?`, as sent (empty when none). */
  std::string query;
  std::string authorization;
  std::string content_type;
  std::string host;
  bool has_origin = false;
  /** The Origin header's value (empty when none). */
  std::string origin;
  /** The client's address, as the socket says (no port). */
  std::string remote_addr;
  /** The body, as long as Content-Length said (the server caps it). */
  std::string body;
};

/**
 * A route of the host's own, answered after the token. GET serves HEAD too. A POST route changes the host, so it is
 * answered only for a local client: 403 when the request has an Origin header (a browser's cross-site POST) or its
 * Host header does not name loopback (DNS rebinding), 415 when its Content-Type is not application/json. The status
 * server serves POST routes on a loopback bind only (StatusHttpRoutesFor).
 */
struct StatusHttpRoute {
  /** "GET" or "POST". */
  std::string method;
  /** The path, without a query (`/control/state`). */
  std::string path;
  /** The answer (StatusHttpJson for a JSON one). */
  std::function<StatusHttpResponse(const StatusHttpRequest&)> answer;
};

/** What the host answers: the status server's own routes read these, and the host's routes are its own. */
struct StatusHttpHost {
  /** `GET /status`: the host's status, as an object. Required. */
  std::function<Object()> status;
  /** `GET /healthz`: the host's health, as an object. Unset: `{"ok":true}`. */
  std::function<Object()> health;
  /** The host's own routes (not /status, /healthz or /metrics, which are the server's). */
  std::vector<StatusHttpRoute> routes;
};

/**
 * One request's answer. The token first (401), for every path; then a POST route (its guards, then its answer); any
 * other method but GET and HEAD 405; `/metrics` (MetricsRegistry::Global's Prometheus text, every collector run; 500
 * when one throws), `/healthz`, `/status`, then a GET route; 404 for the rest. Every error body is JSON
 * (`{"error":"…"}`).
 */
StatusHttpResponse HandleStatusHttpRequest(const StatusHttpRequest& request, const StatusHttpAuthConfig& auth,
                                           const StatusHttpHost& host);

/** `body` as JSON with `code`. */
StatusHttpResponse StatusHttpJson(int code, const Object& body);

/** 500 with a JSON error body (a handler threw). */
StatusHttpResponse StatusHttpInternalError();

/** The routes served on `bind`: its GET routes, and its POST routes only when `bind` is loopback. */
std::vector<StatusHttpRoute> StatusHttpRoutesFor(const StatusHttpBind& bind, std::vector<StatusHttpRoute> routes);

} // namespace pp::core
