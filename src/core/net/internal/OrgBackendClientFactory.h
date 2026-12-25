#pragma once

#include "core/types/ServiceEndpoints.h"
#include "core/net/BlobClient.h"
#include "core/net/ClientCompat.h"
#include "core/net/IDirectoryBackend.h"
#include "core/net/OrgBackendClients.h"

#include <memory>

namespace pp::core {

/** The backend's clients net owns (the relay's message client is messaging's: HttpRelayClient). */
struct OrgBackendClients {
  std::unique_ptr<IDirectoryBackend> directory;
  std::unique_ptr<IRegistrationClient> registration;
  std::unique_ptr<IBlobClient> blob;
  std::unique_ptr<IClientCompatClient> client_compat;
};

/** Clients for the backend at these endpoints (the app's config: relay, directory, registration). */
OrgBackendClients CreateOrgBackendClients(const ServiceEndpointConfig& relay, const DirectoryConfig& directory,
                                          const ServiceEndpointConfig& registration);

} // namespace pp::core
