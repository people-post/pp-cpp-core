#pragma once

#include "core/product/status/StatusHttpProtocol.h"
#include "core/types/CommonNames.h"

#include <atomic>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <thread>

namespace pp::core {

/**
 * A host's small HTTP/1.1 status server (/healthz, /status, /metrics and the host's own routes, StatusHttpProtocol.h),
 * on pp::http. For operators, not for peers: bind loopback (the default) unless an operator exposes it.
 *
 * What a client can hold: each request must arrive within 5 s of its first byte (408 past it), take at most 16 KiB
 * (431 for headers over it, 413 for a body; a body at most 1 KiB), and every connection closes after one answer. Four
 * workers answer; a connection while all four are busy is closed at once. Requests are answered one at a time: the
 * host's functions (its page, status, health and routes) never run concurrently. Every answer says
 * `Cache-Control: no-store`, and a function that throws answers 500 without stopping the server.
 */
class StatusHttpServer {
public:
  /**
   * Asked first, for every request (before the token): an answer, or nullopt to leave it to the status routes. For a
   * page that checks its own clients.
   */
  using PageFn = std::function<std::optional<StatusHttpResponse>(const StatusHttpRequest&)>;

  StatusHttpServer();
  ~StatusHttpServer();

  StatusHttpServer(const StatusHttpServer&) = delete;
  StatusHttpServer& operator=(const StatusHttpServer&) = delete;

  /**
   * Binds `bind` (a numeric host; port 0: any free port, see BoundEndpoint) and serves on a background thread, the
   * host's POST routes only on a loopback bind (StatusHttpRoutesFor). An error (a bad host, a port in use, no status
   * function, a route the server answers or of another method) is returned here, with nothing left running.
   */
  Roe<void> Start(const StatusHttpBind& bind, StatusHttpAuthConfig auth, StatusHttpHost host, PageFn page = {});

  /** Stops listening and waits for the requests in flight: no handler runs after it returns. */
  void Stop();

  bool IsRunning() const { return running_.load(); }
  /** `host:port` as bound (the port the OS chose for 0); empty when not started. */
  std::string BoundEndpoint() const;

private:
  struct Impl;
  std::unique_ptr<Impl> impl_;
  std::thread thread_;
  std::atomic<bool> running_{false};
};

} // namespace pp::core
