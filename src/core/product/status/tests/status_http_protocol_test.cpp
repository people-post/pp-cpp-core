// The status server's answers (core/product/status/StatusHttpProtocol.h): the bind, the token, the server's routes and
// a host's, and the guards on a host's POST route.
#include "core/product/status/StatusHttpProtocol.h"

#include "common/ValueJson.h"
#include "common/metrics/MetricsRegistry.h"

#include <gtest/gtest.h>

#include <stdexcept>
#include <string>
#include <vector>

namespace pp::core {
namespace {

/** A host with a status of its own, and nothing else. */
StatusHttpHost PlainHost() {
  StatusHttpHost host;
  host.status = [] {
    Object status;
    status.set("running", true);
    return status;
  };
  return host;
}

/** A host with one POST route, `/control/mode` {"mode":"…"}, which counts its calls. */
StatusHttpHost HostWithControl(int& calls) {
  StatusHttpHost host = PlainHost();
  host.routes.push_back({"POST", "/control/mode", [&calls](const StatusHttpRequest& request) {
                           ++calls;
                           const auto parsed = TryParseObject(request.body);
                           Object body;
                           body.set("mode", parsed ? parsed->getString("mode").value_or("") : std::string());
                           return StatusHttpJson(200, body);
                         }});
  return host;
}

StatusHttpRequest Get(const std::string& path, const std::string& authorization = {}) {
  StatusHttpRequest request;
  request.method = "GET";
  request.path = path;
  request.authorization = authorization;
  return request;
}

StatusHttpRequest PostControl(const std::string& content_type = "application/json; charset=utf-8",
                              const std::string& host = "127.0.0.1:18518", bool origin = false) {
  StatusHttpRequest request;
  request.method = "POST";
  request.path = "/control/mode";
  request.content_type = content_type;
  request.host = host;
  request.has_origin = origin;
  request.body = R"({"mode":"quiet"})";
  return request;
}

TEST(StatusHttpProtocolTest, ParsesABindAndABarePort) {
  auto def = ParseStatusHttpBind("127.0.0.1:18518");
  ASSERT_TRUE(def);
  EXPECT_EQ(def->host, "127.0.0.1");
  EXPECT_EQ(def->port, 18518);

  auto bare = ParseStatusHttpBind("9090");
  ASSERT_TRUE(bare);
  EXPECT_EQ(bare->host, "127.0.0.1");
  EXPECT_EQ(bare->port, 9090);

  EXPECT_FALSE(ParseStatusHttpBind(""));
  EXPECT_FALSE(ParseStatusHttpBind("   "));
  EXPECT_FALSE(ParseStatusHttpBind("127.0.0.1:0"));
  EXPECT_FALSE(ParseStatusHttpBind("127.0.0.1:x"));
  EXPECT_FALSE(ParseStatusHttpBind("[::1"));
}

TEST(StatusHttpProtocolTest, ParsesIpv6Loopback) {
  auto bind = ParseStatusHttpBind("[::1]:18518");
  ASSERT_TRUE(bind);
  EXPECT_EQ(bind->host, "::1");
  EXPECT_EQ(bind->port, 18518);
  EXPECT_TRUE(IsLoopbackStatusBindHost(bind->host));
}

TEST(StatusHttpProtocolTest, LoopbackDetection) {
  EXPECT_TRUE(IsLoopbackStatusBindHost("127.0.0.1"));
  EXPECT_TRUE(IsLoopbackStatusBindHost("LOCALHOST"));
  EXPECT_TRUE(IsLoopbackStatusBindHost("::1"));
  EXPECT_FALSE(IsLoopbackStatusBindHost("0.0.0.0"));
  EXPECT_FALSE(IsLoopbackStatusBindHost("192.168.1.1"));
}

TEST(StatusHttpProtocolTest, HealthAndStatusAreTheHosts) {
  StatusHttpHost host = PlainHost();
  auto plain_health = TryParseObject(HandleStatusHttpRequest(Get("/healthz"), {}, host).body);
  ASSERT_TRUE(plain_health);
  EXPECT_TRUE(plain_health->getIf<bool>("ok").value_or(false)) << "no health of its own: ok";

  host.health = [] {
    Object health;
    health.set("ok", false);
    health.set("host_running", false);
    return health;
  };
  const auto h = HandleStatusHttpRequest(Get("/healthz"), {}, host);
  EXPECT_EQ(h.status_code, 200);
  EXPECT_EQ(h.content_type, "application/json");
  auto hj = TryParseObject(h.body);
  ASSERT_TRUE(hj);
  EXPECT_FALSE(hj->getIf<bool>("ok").value_or(true));
  EXPECT_TRUE(hj->contains("host_running"));

  const auto s = HandleStatusHttpRequest(Get("/status"), {}, host);
  EXPECT_EQ(s.status_code, 200);
  auto sj = TryParseObject(s.body);
  ASSERT_TRUE(sj);
  EXPECT_TRUE(sj->getIf<bool>("running").value_or(false));

  StatusHttpRequest head = Get("/status");
  head.method = "HEAD";
  EXPECT_EQ(HandleStatusHttpRequest(head, {}, host).status_code, 200) << "GET serves HEAD";
}

TEST(StatusHttpProtocolTest, BearerAuth) {
  StatusHttpAuthConfig auth;
  auth.bearer_token = "s3cret";
  const StatusHttpHost host = PlainHost();
  EXPECT_EQ(HandleStatusHttpRequest(Get("/healthz"), auth, host).status_code, 401);
  EXPECT_EQ(HandleStatusHttpRequest(Get("/healthz", "Bearer nope"), auth, host).status_code, 401);
  EXPECT_EQ(HandleStatusHttpRequest(Get("/healthz", "Bearer s3cre"), auth, host).status_code, 401) << "a prefix";
  EXPECT_EQ(HandleStatusHttpRequest(Get("/healthz", "Basic s3cret"), auth, host).status_code, 401);
  EXPECT_EQ(HandleStatusHttpRequest(Get("/healthz", "Bearer s3cret"), auth, host).status_code, 200);
  EXPECT_EQ(HandleStatusHttpRequest(Get("/healthz", "bearer s3cret"), auth, host).status_code, 200)
      << "the scheme in any case";
  const auto refused = HandleStatusHttpRequest(Get("/nope"), auth, host);
  EXPECT_EQ(refused.status_code, 401) << "the token first, for every path";
  EXPECT_EQ(refused.body, R"({"error":"unauthorized"})");
}

// Operators scrape Prometheus text, behind the same bearer auth.
TEST(StatusHttpProtocolTest, MetricsServesPrometheusTextBehindAuth) {
  MetricsRegistry::Global().Counter("pp_test_scrape_total", "Test counter.").Inc();
  StatusHttpAuthConfig auth;
  auth.bearer_token = "s3cret";
  const StatusHttpHost host = PlainHost();
  EXPECT_EQ(HandleStatusHttpRequest(Get("/metrics"), auth, host).status_code, 401);

  const auto response = HandleStatusHttpRequest(Get("/metrics", "Bearer s3cret"), auth, host);
  EXPECT_EQ(response.status_code, 200);
  EXPECT_EQ(response.content_type.rfind("text/plain; version=0.0.4", 0), 0u);
  EXPECT_NE(response.body.find("# TYPE pp_test_scrape_total counter"), std::string::npos);
}

// A collector that throws fails that scrape with a 500; it must not unwind the server (and the host).
TEST(StatusHttpProtocolTest, MetricsCollectorThrowingAnswers500) {
  const StatusHttpHost host = PlainHost();
  {
    ScopedMetricsCollector bad(MetricsRegistry::Global(),
                               [](MetricsRegistry&) { throw std::out_of_range("collector"); });
    EXPECT_EQ(HandleStatusHttpRequest(Get("/metrics"), {}, host).status_code, 500);
  }
  EXPECT_EQ(HandleStatusHttpRequest(Get("/metrics"), {}, host).status_code, 200) << "the next scrape works";
}

// A host's GET route reads the query as sent; without the route the path is not found.
TEST(StatusHttpProtocolTest, AHostsGetRouteIsServedOnlyWhenSet) {
  StatusHttpRequest find = Get("/lab/find");
  find.query = "id=abc";
  StatusHttpHost host = PlainHost();
  EXPECT_EQ(HandleStatusHttpRequest(find, {}, host).status_code, 404);

  std::vector<std::string> asked;
  host.routes.push_back({"GET", "/lab/find", [&asked](const StatusHttpRequest& request) {
                           asked.push_back(request.query);
                           Object body;
                           body.set("started", true);
                           return StatusHttpJson(202, body);
                         }});
  EXPECT_EQ(HandleStatusHttpRequest(find, {}, host).status_code, 202);
  ASSERT_EQ(asked.size(), 1u);
  EXPECT_EQ(asked.front(), "id=abc");

  StatusHttpAuthConfig auth;
  auth.bearer_token = "secret";
  EXPECT_EQ(HandleStatusHttpRequest(find, auth, host).status_code, 401) << "behind the token too";
  StatusHttpRequest post = find;
  post.method = "POST";
  EXPECT_EQ(HandleStatusHttpRequest(post, {}, host).status_code, 405) << "a GET route takes no POST";
  EXPECT_EQ(asked.size(), 1u);
}

TEST(StatusHttpProtocolTest, UnknownPathAndMethod) {
  const StatusHttpHost host = PlainHost();
  const auto missing = HandleStatusHttpRequest(Get("/nope"), {}, host);
  EXPECT_EQ(missing.status_code, 404);
  EXPECT_EQ(missing.body, R"({"error":"not_found"})");

  StatusHttpRequest post = Get("/status");
  post.method = "POST";
  const auto refused = HandleStatusHttpRequest(post, {}, host);
  EXPECT_EQ(refused.status_code, 405);
  EXPECT_EQ(refused.body, R"({"error":"method_not_allowed"})");
  post.method = "PUT";
  EXPECT_EQ(HandleStatusHttpRequest(post, {}, host).status_code, 405);
}

TEST(StatusHttpProtocolTest, APostRouteAnswersALocalClient) {
  int calls = 0;
  const StatusHttpHost host = HostWithControl(calls);
  const auto answered = HandleStatusHttpRequest(PostControl(), {}, host);
  EXPECT_EQ(answered.status_code, 200);
  EXPECT_EQ(answered.body, R"({"mode":"quiet"})");
  EXPECT_EQ(calls, 1);
}

TEST(StatusHttpProtocolTest, APostRouteHonoursTheBearerToken) {
  int calls = 0;
  const StatusHttpHost host = HostWithControl(calls);
  StatusHttpAuthConfig auth;
  auth.bearer_token = "s3cret";
  StatusHttpRequest request = PostControl();
  EXPECT_EQ(HandleStatusHttpRequest(request, auth, host).status_code, 401);
  request.authorization = "Bearer s3cret";
  EXPECT_EQ(HandleStatusHttpRequest(request, auth, host).status_code, 200);
  EXPECT_EQ(calls, 1);
}

TEST(StatusHttpProtocolTest, APostElsewhereStaysMethodNotAllowed) {
  int calls = 0;
  const StatusHttpHost host = HostWithControl(calls);
  StatusHttpRequest request = PostControl();
  request.path = "/status";
  EXPECT_EQ(HandleStatusHttpRequest(request, {}, host).status_code, 405);
  EXPECT_EQ(calls, 0);
}

// A browser's cross-site POST, a DNS-rebound name and a body not said to be JSON never reach the route.
TEST(StatusHttpProtocolTest, APostRouteRefusesBrowserAndRebindingRequests) {
  int calls = 0;
  const StatusHttpHost host = HostWithControl(calls);
  const auto post = [&host](const std::string& content_type, const std::string& host_header, bool origin) {
    return HandleStatusHttpRequest(PostControl(content_type, host_header, origin), {}, host).status_code;
  };
  EXPECT_EQ(post("text/plain", "127.0.0.1:18518", false), 415);
  EXPECT_EQ(post("", "127.0.0.1:18518", false), 415);
  EXPECT_EQ(HandleStatusHttpRequest(PostControl("text/plain"), {}, host).body,
            R"({"error":"content_type_must_be_application_json"})");
  EXPECT_EQ(post("application/json", "127.0.0.1:18518", true), 403);
  EXPECT_EQ(post("application/json", "evil.example:18518", false), 403);
  EXPECT_EQ(post("application/json", "127.0.0.1.evil.example", false), 403);
  EXPECT_EQ(post("application/json", "", false), 403);
  EXPECT_EQ(HandleStatusHttpRequest(PostControl("application/json", "", false), {}, host).body,
            R"({"error":"forbidden"})");
  EXPECT_EQ(calls, 0);
  EXPECT_EQ(post("application/json", "localhost:1", false), 200);
  EXPECT_EQ(post("application/json", "[::1]:18518", false), 200);
  EXPECT_EQ(post("Application/JSON", "127.0.0.1", false), 200);
  EXPECT_EQ(calls, 3);
}

// A reachable port must not steer the host: on a bind that is not loopback its POST routes are not served, so a POST
// there answers 405; its GET routes are.
TEST(StatusHttpProtocolTest, PostRoutesAreServedOnALoopbackBindOnly) {
  int calls = 0;
  StatusHttpHost host = HostWithControl(calls);
  host.routes.push_back({"GET", "/lab/find", [](const StatusHttpRequest&) { return StatusHttpJson(202, Object{}); }});

  StatusHttpBind loopback;
  EXPECT_EQ(StatusHttpRoutesFor(loopback, host.routes).size(), 2u);
  StatusHttpBind ipv6_loopback{"::1", 0};
  EXPECT_EQ(StatusHttpRoutesFor(ipv6_loopback, host.routes).size(), 2u);

  StatusHttpBind exposed{"0.0.0.0", 18518};
  host.routes = StatusHttpRoutesFor(exposed, host.routes);
  ASSERT_EQ(host.routes.size(), 1u);
  EXPECT_EQ(host.routes.front().method, "GET");
  EXPECT_EQ(HandleStatusHttpRequest(PostControl(), {}, host).status_code, 405);
  EXPECT_EQ(calls, 0);
  EXPECT_EQ(HandleStatusHttpRequest(Get("/lab/find"), {}, host).status_code, 202);
}

} // namespace
} // namespace pp::core
