include(PpCoreCapability)
pp_core_capability(net)

# The relay operator set and certificate, network-free (certificate/: its own folder and target).
add_subdirectory(certificate)

pp_core_add_lib_library(pp_core_net
  SOURCES
    AccountKeyResolver.cpp
    BlobClient.cpp
    BlobQuota.cpp
    BackendGuestLlmClient.cpp
    ClientCompat.cpp
    HttpBlobClient.cpp
    HttpLockerClient.cpp
    HttpClient.cpp
    RelayApiSignPayload.cpp
    RelayMailboxSignPayload.cpp
    RelayBlobSignPayload.cpp
    RelayStore.cpp
    RelayStoreSignPayload.cpp
    RelayStoreAmp.cpp
    RelayStoreHttps.cpp
    RelayStoreTransfer.cpp
    RelayAudience.cpp
    RelayIdentity.cpp
    NodeClaimClient.cpp
    NodeClaimCode.cpp
    RelayLink.cpp
    RelayPayment.cpp
    RetryAfter.cpp
    RelayOfferMarks.cpp
    RelayOwner.cpp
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
    pp_core_blob_id
    pp_core_error
    pp_core_error_curl
    pp_core_crypto
    pp_core_tls
    pp_core_people
    pp_core_payment_codec
    pp_mesh_types # the directory's node list is the mesh's
    CURL::libcurl)

# Post-DNS SSRF guard socket (OS backend next to HttpClient).
if(WIN32)
  target_sources(pp_core_net PRIVATE PublicOnlySocket_Win32.cpp)
else()
  target_sources(pp_core_net PRIVATE PublicOnlySocket_Posix.cpp)
endif()

if(PP_BUILD_TESTS)
  # Mock backend clients: test binaries only, never linked into the app or a serving node.
  pp_core_add_lib_library(pp_core_net_testing
    SOURCES
      testing/MockOrgBackendClients.cpp
    PUBLIC_LIBS
      pp_core_net)
  pp_core_add_own_test_subdirectory(tests)
endif()

include(PpCoreDomain)
include(PpCoreBase)
pp_core_add_domain_library(pp_core_net_registration
  SOURCES
    RegistrationClient.cpp
    BackendLlmKeyRenewal.cpp
    ProviderReceipts.cpp
    RelayRegistrationsWorkflow.cpp
  PUBLIC_LIBS
    pp_core_net
    pp_core_people)

# The client's binding of the people it serves (AccountKeyResolver, and OwnCards on it): tests that need people's
# peers library, which a headless build has not.
if(NOT PP_HEADLESS AND PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(peers/tests)
endif()
