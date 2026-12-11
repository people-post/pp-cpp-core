// pp::http's server defaults: a second server cannot bind a port the first holds unless both ask for
// ServerConfig::reuse_port, and a server with refuse_when_busy answers the connections that arrive right after it
// starts listening (its workers still starting count as free).

#include "client.h"
#include "server.h"

#include <cstdio>
#include <thread>

namespace {

int failures = 0;

void Check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++failures;
  }
}

void TestPortNotSharedByDefault() {
  httplib::Server first;
  const int port = first.bind_to_any_port("127.0.0.1");
  Check(port > 0, "default: the first server binds");
  httplib::Server second;
  Check(!second.bind_to_port("127.0.0.1", port), "default: a second server cannot bind the same port");

#ifndef _WIN32
  httplib::ServerConfig shared;
  shared.reuse_port = true;
  httplib::Server a(shared);
  const int shared_port = a.bind_to_any_port("127.0.0.1");
  httplib::Server b(shared);
  Check(shared_port > 0 && b.bind_to_port("127.0.0.1", shared_port),
        "reuse_port: two servers that both ask for it share the port");
#endif
}

void TestNoRefusalWhileWorkersStart() {
  for (int round = 0; round < 20; ++round) {
    httplib::ServerConfig config;
    config.pool.count = 2;
    config.pool.max_count = 2;
    config.pool.refuse_when_busy = true;
    httplib::Server server(config);
    server.Get("/", [](const httplib::Request&, httplib::Response& res) { res.set_content("ok", "text/plain"); });
    const int port = server.bind_to_any_port("127.0.0.1");
    std::thread listener([&server] { server.listen_after_bind(); });
    server.wait_until_ready();
    httplib::Client client("127.0.0.1", port);
    const auto ok = client.Get("/");
    Check(ok && ok->status == 200, "refuse_when_busy: a request right after start is answered");
    server.stop();
    listener.join();
  }
}

} // namespace

int main() {
  TestPortNotSharedByDefault();
  TestNoRefusalWhileWorkersStart();
  if (failures == 0) {
    std::printf("http server defaults: port not shared, no refusal at start: ok\n");
  }
  return failures == 0 ? 0 : 1;
}
