#pragma once

#include <string>
#include <vector>

namespace pp::core {

// The backend's endpoints from the app's config, as values: the app reads them from its config file and passes them
// to what builds the clients.

struct ServiceEndpointConfig {
  std::string base_url;
  /** http now; amp = the directory protocol over Amp, served by the mesh host (not the HTTP backend clients). */
  std::string transport = "http";
  /**
   * The relay's id, `relay:…` (a relay address carries it): what its certificate must prove (`GET /v1/relay-identity`);
   * the audience of its signed calls is that certificate's transport PeerId. `relay` / `registration` only; the build's
   * for prod / staging / dev (`pending` while that environment's operator set is not made: the relay is not used), the
   * config's `relay_id` for a custom backend. Empty: none named (where first use is allowed, the app pins its first
   * valid certificate, with a warning).
   */
  std::string relay_id;

  bool operator==(const ServiceEndpointConfig& other) const {
    return base_url == other.base_url && transport == other.transport && relay_id == other.relay_id;
  }
  bool operator!=(const ServiceEndpointConfig& other) const { return !(*this == other); }
};

/**
 * Directory / phone-book endpoints: one provider, `base_url` (+ `transport`), as the defaults and the
 * backend choice set it; or an ordered `providers[]` with failover, whose first base_url mirrors.
 */
struct DirectoryConfig {
  std::string base_url;
  std::string transport = "http";
  std::vector<ServiceEndpointConfig> providers;

  bool operator==(const DirectoryConfig& other) const {
    return base_url == other.base_url && transport == other.transport && providers == other.providers;
  }
  bool operator!=(const DirectoryConfig& other) const { return !(*this == other); }
};

/** Effective ordered provider list (providers, else single base_url entry). */
std::vector<ServiceEndpointConfig> EffectiveDirectoryProviders(const DirectoryConfig& config);

/** If base_url empty but providers set, mirror providers[0] into base_url/transport. */
void NormalizeDirectoryConfig(DirectoryConfig& config);

} // namespace pp::core
