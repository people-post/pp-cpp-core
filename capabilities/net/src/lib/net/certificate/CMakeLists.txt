# The relay operator set and certificate (RelayCertificate.h) and the relay origin rules it uses. No network code in
# their closure, checked here at configure (cmake/PpLinkClosure.cmake), and in their includes, checked by
# scripts/check/check_base_includes.sh (nothing else of lib/net/, no curl, TLS or socket header): an offline signer
# links them (pp-ledger-apps' Signer, its operator app). Their tests link this target alone.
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

if(PP_BROWSER_BUILD_TESTS)
  add_subdirectory(tests)
endif()
