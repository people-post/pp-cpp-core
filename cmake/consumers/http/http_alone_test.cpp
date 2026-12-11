// pp::http alone: a server on 127.0.0.1 at a port the system picks, a client that GETs and POSTs to it, and a stop
// from another thread that ends listen_after_bind().

#include "client.h"
#include "server.h"

#include <cstdio>
#include <string>
#include <thread>

namespace {

int Fail(const char* what) {
  std::fprintf(stderr, "FAIL: %s\n", what);
  return 1;
}

} // namespace

int main() {
  httplib::ServerConfig config;
  config.limits.payload_max = 1024;
  httplib::Server server(config);
  server.Get("/ping", [](const httplib::Request&, httplib::Response& res) { res.set_content("pong", "text/plain"); });
  server.Post("/echo", [](const httplib::Request& req, httplib::Response& res) {
    res.set_content(req.body, "application/json");
  });

  const int port = server.bind_to_any_port("127.0.0.1");
  if (port <= 0) {
    return Fail("bind_to_any_port");
  }
  std::thread listener([&server] { server.listen_after_bind(); });
  server.wait_until_ready();

  int result = 0;
  httplib::Client client("127.0.0.1", port);
  const auto pong = client.Get("/ping");
  if (!pong || pong->status != 200 || pong->body != "pong") {
    result = Fail("GET /ping");
  }
  const auto echo = client.Post("/echo", "{\"n\":1}", "application/json");
  if (!echo || echo->status != 200 || echo->body != "{\"n\":1}") {
    result = Fail("POST /echo");
  }
  const auto too_big = client.Post("/echo", std::string(4096, 'x'), "text/plain");
  if (!too_big || too_big->status != 413) {
    result = Fail("a body over payload_max is refused with 413");
  }

  server.stop();
  listener.join();
  if (server.is_running()) {
    result = Fail("stop");
  }
  if (result == 0) {
    std::printf("http alone: GET, POST, 413 and stop on port %d: ok\n", port);
  }
  return result;
}
