# cpp-httplib (pp's fork)

[cpp-httplib](https://github.com/yhirose/cpp-httplib) 0.32 by Yuji Hirose, MIT ([LICENSE](LICENSE)), forked by People
Post. Built as `pp_core_http` (`pp::http`, [CMakeLists.txt](CMakeLists.txt)); add it alone with
[`cmake/PpCoreHttp.cmake`](../../cmake/PpCoreHttp.cmake). The namespace stays `httplib`.

## How it differs from upstream

1. **Split files.** Upstream's single header is split into `core.cc`, `ssl.cc` and `ws.cc`, with the headers
   `config.h`, `types.h`, `platform.h`, `stream.h`, `server.h`, `client.h`, `ws.h` and `ssl.h`; `httplib.h` is the
   umbrella. Prefer `server.h` or `client.h`.
2. **Runtime tunables.** In place of the `CPPHTTPLIB_*` tunable macros: `Timeouts`, `Limits`, `ThreadPoolConfig`,
   `ServerConfig`, `ClientConfig` and `WebsocketConfig` (`config.h`), stored per instance
   (`httplib::Server server(ServerConfig{...})`). The feature gates (`CPPHTTPLIB_OPENSSL_SUPPORT`,
   `CPPHTTPLIB_ZLIB_SUPPORT`) stay compile-time, set by the target's options (`PP_CORE_HTTP_TLS`, `PP_CORE_HTTP_ZLIB`).

The API is the fork's, not upstream's. Taking a newer upstream means re-applying these two changes by hand.
