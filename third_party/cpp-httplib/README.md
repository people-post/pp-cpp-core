# cpp-httplib (pp's fork)

[cpp-httplib](https://github.com/yhirose/cpp-httplib) 0.32 by Yuji Hirose, MIT ([LICENSE](LICENSE)), forked by People
Post. Built as `pp_core_http` (`pp::http`, [CMakeLists.txt](CMakeLists.txt)); add it alone with
[`cmake/PpCoreHttp.cmake`](../../cmake/PpCoreHttp.cmake). The namespace stays `httplib`.

## How it differs from upstream

1. **Split files.** Upstream's single header is split into `core.cc`, `ssl.cc` and `ws.cc`, with the headers
   `config.h`, `types.h`, `platform.h`, `stream.h`, `server.h`, `client.h`, `ws.h` and `ssl.h`; `httplib.h` is the
   umbrella. Prefer `server.h` or `client.h`. `internal.h` is the files' own: each function one file uses from
   another is declared there, and a template they share is defined there (no user includes it).
2. **Runtime tunables.** In place of the `CPPHTTPLIB_*` tunable macros: `Timeouts`, `Limits`, `ThreadPoolConfig`,
   `ServerConfig`, `ClientConfig` and `WebsocketConfig` (`config.h`), stored per instance
   (`httplib::Server server(ServerConfig{...})`). The feature gates (`CPPHTTPLIB_OPENSSL_SUPPORT`,
   `CPPHTTPLIB_ZLIB_SUPPORT`) stay compile-time, set by the target's options (`PP_CORE_HTTP_TLS`, `PP_CORE_HTTP_ZLIB`).

3. **Server limits**, each off by default: `Timeouts::server_request_msec` (a deadline for one request to arrive,
   from its first byte; past it, 408 and the connection closes), `Limits::request_max` (a byte budget for the request
   line, headers and body together; 431 for headers over it, 413 for a body, and the connection closes) and
   `ThreadPoolConfig::refuse_when_busy` (a new connection while every worker is busy is closed at once instead of
   queued). They live in `Stream` (`set_request_limits`, `end_request_limits`; a WebSocket lifts them after its
   upgrade), `ThreadPool` and `Server::process_request`. Base workers still starting count as free, so the first
   connections after `listen_after_bind` are not refused. `SSLServer` takes the same `ServerConfig` (each
   constructor's last argument), so an HTTPS server has these limits too.
4. **Listener options.** The listener sets `SO_REUSEADDR` (on Windows `SO_EXCLUSIVEADDRUSE`), not upstream's
   `SO_REUSEPORT`: another process cannot bind the same port and share its connections unless both ask for
   `ServerConfig::reuse_port`.
5. **Lingering close.** A server connection closed with unread input pending (a 408 or 431 sent to a client still
   sending) stops sending first, drops what keeps arriving for up to 200 ms, then closes, so the system's reset does
   not discard the reply (Windows does).

The API is the fork's, not upstream's. Taking a newer upstream means re-applying these changes by hand.
