include(PpCoreCapability)
pp_core_capability(net)

# The relay operator set and certificate, network-free (certificate/: its own folder and target).
add_subdirectory(certificate)

pp_core_add_lib_library(pp_core_net
  SOURCES
    BlobClient.cpp
    BlobQuota.cpp
    BriefGuestLlmClient.cpp
    ClientCompat.cpp
    HttpBlobClient.cpp
    HttpLockerClient.cpp
    HttpClient.cpp
    RelayApiSignPayload.cpp
    RelayMailboxSignPayload.cpp
    RelayBlobSignPayload.cpp
    RelayAudience.cpp
    RelayIdentity.cpp
    RelayLink.cpp
    RelayRegistrationClient.cpp
    HttpRelayTransport.cpp
    RelayInboxCursor.cpp
    RelayPins.cpp
    RemoteSwitches.cpp
    RelayPinStore.cpp
    RelaySignBytes.cpp
    RegistrationSignPayload.cpp
    OrgBackendClientFactory.cpp
    OrgBackendClientsImpl.cpp
    OurRelaysStore.cpp
    ProfileIconClient.cpp
    ProfileIconFetch.cpp
    SwitchableDirectoryClient.cpp
  PUBLIC_LIBS
    pp_core_net_cert
    pp_core_error
    pp_core_error_curl
    pp_core_crypto
    pp_core_tls
    pp_core_people
    CURL::libcurl)

# Post-DNS SSRF guard socket (OS backend next to HttpClient; see docs/architecture/PLATFORM_CODE.md).
if(WIN32)
  target_sources(pp_core_net PRIVATE PublicOnlySocket_Win32.cpp)
else()
  target_sources(pp_core_net PRIVATE PublicOnlySocket_Posix.cpp)
endif()

if(PP_BUILD_TESTS)
  # Mock backend clients: test binaries only, never linked into the app or pp-node.
  pp_core_add_lib_library(pp_core_net_testing
    SOURCES
      testing/MockOrgBackendClients.cpp
    PUBLIC_LIBS
      pp_core_net)
  pp_add_test_subdirectory(tests)
endif()

include(PpCoreDomain)
include(PpCoreBase)
pp_core_add_domain_library(pp_core_net_registration
  SOURCES
    RegistrationClient.cpp
    BriefLlmKeyRenewal.cpp
    ProviderReceipts.cpp
    RelayRegistrationsWorkflow.cpp
  PUBLIC_LIBS
    pp_core_net
    pp_core_people)
