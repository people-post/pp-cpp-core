// pp::http's server limits, off by default and each on here: the whole-request deadline (Timeouts::
// server_request_msec) against a client that sends a header line every 100 ms, the request byte budget
// (Limits::request_max) against oversized headers and an oversized body, and ThreadPoolConfig::refuse_when_busy with
// one worker held by an idle connection. Raw sockets play the misbehaving clients.

#include "client.h"
#include "server.h"

#include <chrono>
#include <cstdio>
#include <string>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
using RawSocket = SOCKET;
const RawSocket kNoSocket = INVALID_SOCKET;
void CloseRaw(RawSocket s) {
  closesocket(s);
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using RawSocket = int;
const RawSocket kNoSocket = -1;
void CloseRaw(RawSocket s) {
  close(s);
}
#endif

namespace {

using Clock = std::chrono::steady_clock;

int failures = 0;

void Check(bool ok, const char* what) {
  if (!ok) {
    std::fprintf(stderr, "FAIL: %s\n", what);
    ++failures;
  }
}

RawSocket Connect(int port) {
  RawSocket s = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(static_cast<unsigned short>(port));
  inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
  if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
    CloseRaw(s);
    return kNoSocket;
  }
#ifdef _WIN32
  DWORD timeout_ms = 3000;
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout_ms), sizeof(timeout_ms));
#else
  timeval timeout{3, 0};
  setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
#endif
  return s;
}

bool Send(RawSocket s, const std::string& data) {
  return send(s, data.data(), static_cast<int>(data.size()), 0) == static_cast<int>(data.size());
}

// Everything the server sends until it closes the connection (or 3 s pass).
std::string ReadToClose(RawSocket s) {
  std::string out;
  char buf[1024];
  for (;;) {
    const auto n = recv(s, buf, sizeof(buf), 0);
    if (n <= 0) {
      break;
    }
    out.append(buf, static_cast<size_t>(n));
  }
  return out;
}

bool StartsWithStatus(const std::string& response, int status) {
  return response.rfind("HTTP/1.1 " + std::to_string(status), 0) == 0;
}

struct Running {
  httplib::Server& server;
  int port;
  std::thread listener;

  explicit Running(httplib::Server& s) : server(s), port(s.bind_to_any_port("127.0.0.1")) {
    listener = std::thread([this] { server.listen_after_bind(); });
    server.wait_until_ready();
  }
  ~Running() {
    server.stop();
    listener.join();
  }
};

void TestRequestDeadline() {
  httplib::ServerConfig config;
  config.timeouts.server_request_msec = 300;
  httplib::Server server(config);
  server.Get("/", [](const httplib::Request&, httplib::Response& res) { res.set_content("ok", "text/plain"); });
  Running running(server);

  const RawSocket s = Connect(running.port);
  Check(s != kNoSocket, "deadline: connect");
  const auto start = Clock::now();
  Send(s, "GET / HTTP/1.1\r\nHost: x\r\n");
  // A header line every 100 ms: each read is quick, the request never completes.
  std::thread drip([s] {
    for (int i = 0; i < 30; ++i) {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
      if (!Send(s, "X-Slow: 1\r\n")) {
        return;
      }
    }
  });
  const auto response = ReadToClose(s);
  const auto elapsed = Clock::now() - start;
  drip.join();
  CloseRaw(s);
  Check(StartsWithStatus(response, 408), "deadline: a dripping request is answered 408");
  Check(elapsed < std::chrono::milliseconds(1500), "deadline: and closed soon after the deadline");

  // A prompt request is untouched.
  httplib::Client client("127.0.0.1", running.port);
  const auto ok = client.Get("/");
  Check(ok && ok->status == 200, "deadline: a prompt request succeeds");
}

void TestRequestBudget() {
  httplib::ServerConfig config;
  config.limits.request_max = 1024;
  httplib::Server server(config);
  server.Post("/",
              [](const httplib::Request& req, httplib::Response& res) { res.set_content(req.body, "text/plain"); });
  Running running(server);

  // Headers over the budget (each line within header_max_length).
  RawSocket s = Connect(running.port);
  std::string request = "POST / HTTP/1.1\r\nHost: x\r\n";
  for (int i = 0; i < 20; ++i) {
    request += "X-Pad-" + std::to_string(i) + ": " + std::string(100, 'p') + "\r\n";
  }
  request += "Content-Length: 0\r\n\r\n";
  Send(s, request);
  auto response = ReadToClose(s);
  CloseRaw(s);
  Check(StartsWithStatus(response, 431), "budget: headers over request_max are answered 431 and closed");

  // Headers over it followed by more bytes the server never reads: the 431 must still arrive (a close with unread input
  // pending resets the connection, which can drop the reply unless the server closes gracefully).
  for (int round = 0; round < 10; ++round) {
    s = Connect(running.port);
    Send(s, request + std::string(256 * 1024, 'x'));
    response = ReadToClose(s);
    CloseRaw(s);
    Check(StartsWithStatus(response, 431), "budget: a 431 arrives even with unread input behind the headers");
  }

  // A body that would go over it, refused from Content-Length before it is read.
  s = Connect(running.port);
  Send(s, "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 2000\r\n\r\n");
  response = ReadToClose(s);
  CloseRaw(s);
  Check(StartsWithStatus(response, 413), "budget: a body over request_max is answered 413 and closed");

  // Within it, all is as usual.
  httplib::Client client("127.0.0.1", running.port);
  const auto ok = client.Post("/", std::string(200, 'b'), "text/plain");
  Check(ok && ok->status == 200 && ok->body.size() == 200, "budget: a request within request_max succeeds");
}

void TestRefuseWhenBusy() {
  httplib::ServerConfig config;
  config.pool.count = 1;
  config.pool.max_count = 1;
  config.pool.refuse_when_busy = true;
  httplib::Server server(config);
  server.Get("/", [](const httplib::Request&, httplib::Response& res) { res.set_content("ok", "text/plain"); });
  Running running(server);

  // The only worker is held by a connection that sends nothing (it waits there for its first request).
  const RawSocket held = Connect(running.port);
  Check(held != kNoSocket, "refuse: connect the holder");
  std::this_thread::sleep_for(std::chrono::milliseconds(200));

  const RawSocket refused = Connect(running.port);
  const auto start = Clock::now();
  Send(refused, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
  const auto response = ReadToClose(refused);
  CloseRaw(refused);
  Check(response.empty(), "refuse: a connection while the worker is busy gets no answer");
  Check(Clock::now() - start < std::chrono::milliseconds(1000), "refuse: and is closed at once");

  // Once the holder goes, the worker serves again.
  CloseRaw(held);
  std::this_thread::sleep_for(std::chrono::milliseconds(200));
  httplib::Client client("127.0.0.1", running.port);
  const auto ok = client.Get("/");
  Check(ok && ok->status == 200, "refuse: served again once the worker is free");
}

} // namespace

int main() {
#ifdef _WIN32
  WSADATA wsa;
  WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
  TestRequestDeadline();
  TestRequestBudget();
  TestRefuseWhenBusy();
  if (failures == 0) {
    std::printf("http server limits: deadline, budget and refuse-when-busy: ok\n");
  }
  return failures == 0 ? 0 : 1;
}
