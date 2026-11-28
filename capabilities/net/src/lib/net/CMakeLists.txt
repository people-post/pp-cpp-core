# The relay operator set and certificate (RelayCertificate.h) and the relay origin rules it uses: no network code in
# their closure (checked below), so an offline signer can link them (pp-ledger-apps' Signer, its operator app).
pp_browser_add_lib_library(pp_lib_net_certificate
  SOURCES
    RelayCertificate.cpp
    RelayOrigins.cpp
  PUBLIC_LIBS
    pp_foundation_error
    pp_foundation_crypto
    pp_lib_people)
include(PpLinkClosure)
pp_assert_network_free(pp_lib_net_certificate REASON "an offline signer links it")

pp_browser_add_lib_library(pp_lib_net
  SOURCES
    BlobClient.cpp
    BlobQuota.cpp
    BriefGuestLlmClient.cpp
    ClientCompat.cpp
    HttpBlobClient.cpp
    HttpLockerClient.cpp
    HttpClient.cpp
    RelayApiSignPayload.cpp
    RelayBlobSignPayload.cpp
    RelayAudience.cpp
    RelayIdentity.cpp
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
    pp_lib_net_certificate
    pp_foundation_error
    pp_foundation_curl_error
    pp_foundation_crypto
    pp_foundation_tls
    pp_lib_people
    CURL::libcurl)

# Post-DNS SSRF guard socket (OS backend next to HttpClient; see docs/architecture/PLATFORM_CODE.md).
if(WIN32)
  target_sources(pp_lib_net PRIVATE PublicOnlySocket_Win32.cpp)
else()
  target_sources(pp_lib_net PRIVATE PublicOnlySocket_Posix.cpp)
endif()

if(PP_BROWSER_BUILD_TESTS)
  # Mock backend clients: test binaries only, never linked into the app or pp-node.
  pp_browser_add_lib_library(pp_lib_net_testing
    SOURCES
      testing/MockOrgBackendClients.cpp
    PUBLIC_LIBS
      pp_lib_net)
  add_subdirectory(tests)
endif()
