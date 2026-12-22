#include "core/product/status/StatusHttpServer.h"

#include "common/Error.h"
#include "common/LogText.h"
#include "common/Logger.h"

#include <httplib.h> // pp::http, pp-cpp-core's fork of cpp-httplib

#include <cerrno>
#include <cstring>
#include <mutex>
#include <string>
#include <utility>

#ifdef _WIN32
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <sys/socket.h>
#endif

namespace pp::core {
namespace {

// A client that opens connections and sends nothing, or one byte at a time, cannot hold the host's threads or file
// descriptors: a request must arrive within the deadline (from its first byte; a silent connection is dropped after
// the keep-alive wait, also 5 s), stay within the byte budget, and only so many are served at once.
httplib::ServerConfig StatusServerConfig() {
  httplib::ServerConfig config;
  config.timeouts.server_request_msec = 5000;
  config.limits.request_max = 16 * 1024;
  config.limits.payload_max = 1024;       // a POST route's body is a few bytes
  config.limits.keep_alive_max_count = 1; // each answer is the connection's last (Connection: close)
  config.pool.count = 4;
  config.pool.max_count = 4;
  config.pool.refuse_when_busy = true;
  // The port is this host's alone (pp::http's default, said here): a second host on the machine fails to start instead
  // of taking half the requests, and a restart still binds while old connections wait out TIME_WAIT.
  config.reuse_port = false;
  return config;
}

bool IsNumericHost(const std::string& host) {
  unsigned char address[16];
  return inet_pton(AF_INET, host.c_str(), address) == 1 || inet_pton(AF_INET6, host.c_str(), address) == 1;
}

/** The request as StatusHttpProtocol's handler reads it: the path and query as sent, the headers it looks at. */
StatusHttpRequest ToStatusRequest(const httplib::Request& req) {
  StatusHttpRequest out;
  out.method = req.method;
  out.path = req.target;
  if (const auto q = out.path.find('?'); q != std::string::npos) {
    out.query = out.path.substr(q + 1);
    out.path.resize(q);
  }
  out.authorization = req.get_header_value("Authorization");
  out.content_type = req.get_header_value("Content-Type");
  out.host = req.get_header_value("Host");
  out.has_origin = req.has_header("Origin");
  out.origin = req.get_header_value("Origin");
  out.remote_addr = req.remote_addr;
  out.body = req.body;
  return out;
}

/** Why the server cannot serve `host` ("" when it can). */
std::string HostProblem(const StatusHttpHost& host) {
  if (!host.status) {
    return "status HTTP status callback required";
  }
  for (const StatusHttpRoute& route : host.routes) {
    if (route.method != "GET" && route.method != "POST") {
      return "status HTTP route " + route.path + ": method must be GET or POST, not " + route.method;
    }
    if (!route.answer) {
      return "status HTTP route " + route.method + " " + route.path + " has no answer";
    }
    if (route.path == "/status" || route.path == "/healthz" || route.path == "/metrics") {
      return "status HTTP route " + route.path + " is the server's own";
    }
  }
  return {};
}

} // namespace

struct StatusHttpServer::Impl {
  Impl() : server(StatusServerConfig()) {}

  httplib::Server server;
  StatusHttpAuthConfig auth;
  StatusHttpHost host;
  PageFn page;
  std::string bound;
  std::mutex answering; // one request at a time: the host's functions are not called concurrently

  void Answer(const httplib::Request& req, httplib::Response& res) {
    const StatusHttpRequest request = ToStatusRequest(req);
    StatusHttpResponse response;
    {
      std::lock_guard<std::mutex> lock(answering);
      std::optional<StatusHttpResponse> paged;
      try {
        paged = page ? page(request) : std::nullopt;
      } catch (...) {
        paged = StatusHttpInternalError();
      }
      if (paged) {
        response = std::move(*paged);
      } else {
        try {
          response = HandleStatusHttpRequest(request, auth, host);
        } catch (...) {
          response = StatusHttpInternalError(); // a request never stops the server
        }
      }
    }
    res.status = response.status_code;
    res.set_header("Cache-Control", "no-store");
    res.set_content(std::move(response.body), response.content_type);
  }
};

StatusHttpServer::StatusHttpServer() = default;

StatusHttpServer::~StatusHttpServer() {
  Stop();
}

std::string StatusHttpServer::BoundEndpoint() const {
  if (!impl_) {
    return {};
  }
  return impl_->bound;
}

Roe<void> StatusHttpServer::Start(const StatusHttpBind& bind, StatusHttpAuthConfig auth, StatusHttpHost host,
                                  PageFn page) {
  if (impl_) {
    return Error("status HTTP server already running");
  }
  if (const std::string problem = HostProblem(host); !problem.empty()) {
    return Error(problem);
  }
  if (!IsNumericHost(bind.host)) {
    return Error("invalid status HTTP bind host: not a numeric address");
  }

  auto impl = std::make_unique<Impl>();
  impl->auth = std::move(auth);
  host.routes = StatusHttpRoutesFor(bind, std::move(host.routes));
  impl->host = std::move(host);
  impl->page = std::move(page);
  // Every path and method goes to StatusHttpProtocol's handler, which checks the token first and answers what it does
  // not serve (404, 405) in JSON. GET serves HEAD too.
  auto* raw = impl.get();
  const auto answer = [raw](const httplib::Request& req, httplib::Response& res) { raw->Answer(req, res); };
  impl->server.Get(".*", answer);
  impl->server.Post(".*", answer);
  impl->server.Put(".*", answer);
  impl->server.Patch(".*", answer);
  impl->server.Delete(".*", answer);
  impl->server.Options(".*", answer);

  int port = bind.port;
  errno = 0;
  if (bind.port == 0) {
    port = impl->server.bind_to_any_port(bind.host);
  } else if (!impl->server.bind_to_port(bind.host, bind.port)) {
    port = -1;
  }
  if (port <= 0) {
    const int error = errno;
    return Error("status HTTP cannot listen on " + logging::LogHostPort(bind.host, bind.port) +
                 (error != 0 ? std::string(": ") + std::strerror(error) : std::string()));
  }
  impl->bound = bind.host + ":" + std::to_string(port);
  const std::string bound_text = logging::LogHostPort(bind.host, static_cast<uint16_t>(port));

  impl_ = std::move(impl);
  running_.store(true);
  thread_ = std::thread([this, raw, bound_text]() {
    logging::getLogger("StatusHttp").info << "status HTTP listening on " << bound_text
                                          << " (/healthz, /status, /metrics)";
    raw->server.listen_after_bind();
    running_.store(false);
  });
  // Listening once this returns: a Stop() from here on ends listen_after_bind.
  raw->server.wait_until_ready();
  return {};
}

void StatusHttpServer::Stop() {
  if (!impl_) {
    return;
  }
  impl_->server.stop(); // closes the listening socket; listen_after_bind then waits for its workers
  if (thread_.joinable()) {
    thread_.join();
  }
  impl_.reset();
  running_.store(false);
}

} // namespace pp::core
