# product — capability docs

The headless part of the product's base that both apps use identically: an app and a node read the same backends, keep their files in the same layout, open the same profiles and name their builds the same way. Only apps include it; no capability builds on it. It builds on the base alone.

| Folder | Target | Contents |
|--------|--------|----------|
| [`product/`](../src/core/product/) | `pp_core_product` | The build's identity: its version (`AppVersion.h`), the commit and tag (`BuildInfo.h`), the dev-tool switches (`DevTools.h`) |
| [`product/`](../src/core/product/) (`os/`, `desktop/`) | `pp_core_platform` | The backends a build can run and what is compiled in for them: origins, relay ids, relay certificates, the tester gate, `relay.content_sha256` (`DeploymentProfile.h`, `BackendTable.h`); the platform (`Platform.h`), its paths (`IPathProvider.h`, `DesktopPathProvider.h`), the log defaults; the executable's path, the data-folder lock, process stats, thread names (`os/`) |
| [`product/`](../src/core/product/) | `pp_core_product_data` | Where the apps keep their files (`AppPaths.h`), the profiles and their manifests, the mesh role, and the config file's sections both apps read (`ConfigSectionsJson.h`: mesh, service endpoints, a custom backend's services) |
| [`product/status/`](../src/core/product/status/) | `pp_core_product_status` | A host's status server for its operator (`StatusHttpServer.h`: `/healthz`, `/status`, `/metrics` and the host's own routes, behind a bearer token, loopback by default, on `pp::http`) and its process and build metrics (`ProcessMetrics.h`: `pp_build_info`, `pp_process_*`). The apps do not link it, and a build compiles it only when something does; none on a phone |

**Not here** (the desktop app's own): its config (`AppConfig`, `Config`, `ConfigJson`), preferences and session, its text catalogs, its name and slug (`ProductBranding.h`) and the names it hands core (`SetProductIdentity`, in the base: `core/base/ProductIdentity.h`; `ProductDirBasename` reads its folder name), and the platform hooks only the app uses (assets, credentials, the GUI platform). A node's config is its own, read from the same file keys with the same rules.

**The mesh section** (`MeshConfig`, `core/product/MeshConfig.h`; the old path `core/types/MeshConfig.h` forwards to it until core's next major; `mesh` in the file): besides the role, the seeds and the services' settings, it
carries the host's limits, `mesh.limits` (pp-cpp-mesh-types `MeshLimits`, since v4.0.0): overrides of the role's preset
in the mesh, each key optional and written only when set. Counts are plain numbers — `max_links`,
`max_pending_inbound`, `per_source`, `max_sources`, `per_association`, `opens`; durations carry their unit —
`min_rekey_interval_ms`, `unanswered_send_window_ms`, `turn_budget_us`, `active_heartbeat_ms`, `standby_heartbeat_ms`, `active_silence_failover_ms`,
`active_silence_lost_ms`, `reconnect_window_ms`, `migrate_timeout_ms`. The link table and the timers are positive; an
Amp budget (`per_source`, `max_sources`, `per_association`, `opens`), `min_rekey_interval_ms`,
`unanswered_send_window_ms` (a link's unanswered sends never probed) and `turn_budget_us` may be 0 (off). A key absent, `null`, not an integer, negative or out of range is not read (the preset's stays).
A live path's five timers (`active_heartbeat_ms`, `standby_heartbeat_ms`, `active_silence_failover_ms`,
`active_silence_lost_ms`, `migrate_timeout_ms`) are also read into the host's own settings, `MeshConfig::path_timers`
(pp-specs programs/dependency-graph DG008, § 2.6), with the same ranges; on write a limit that is set is written as
it was, and one left unset takes the path timer's value. `reconnect_window_ms` is `MeshLimits`' only.
`mesh.capacity` keeps `reservations`, `bridges` and `group_calls`. The link table's size was `mesh.capacity.links`
before v4.0.0: a file that still has it is read into `mesh.limits.max_links` when that is not set, with a warning on
the `Config` logger naming the new key, and it is never written back.

**The status server** answers one request at a time within a fixed budget: 5 s from a request's first byte (408 past
it), 16 KiB a request (431 for headers, 413 for a body; a body at most 1 KiB), one answer per connection, four
workers and a connection refused while all four are busy, `Cache-Control: no-store` on every answer. The token comes
first, for every path. The host hands in its `/status` (and `/healthz`) object and its own routes; a POST route is
served on a loopback bind only, to a client without an `Origin` header whose `Host` names loopback, with a JSON body
(403, 415). The server names no host: what `/status` says and which routes exist are the host's. Its environment is
read with the base's typed reads (`core/base/EnvRead.h`). It serves plain HTTP unless the build set `PP_CORE_HTTP_TLS`
before `pp::http` was first included, and on Windows it needs Windows 10 (its folder builds with `_WIN32_WINNT` 0x0A00).

**Paths:** everything in [`product/`](../src/core/product/), included as `"core/product/…"` (`"core/product/DeploymentProfile.h"`). Its tests carry the CTest label `capability:product`; the platform ones run headless now, as a node's build does.

**Below it:** the base.

These are the capability's own docs.
