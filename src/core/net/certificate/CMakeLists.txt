# The relay operator set and certificate (RelayCertificate.h), the relay origin rules it uses, and the records signed
# with a provider's authority that a relay's certificate proves (RelayOwnership.h: who owns a relay; NodeRelayRecords.h:
# a node relay's invites and offers; ProviderReceipt.h: the provider receipt and its revoke, pp-specs
# PROVIDER_RECEIPT.md). No network code in their closure, checked here at configure (cmake/PpLinkClosure.cmake), and in
# their includes by their tests, which link this target alone (nothing else of core/net/, no curl, TLS or socket
# header): an offline signer links them (a signing app, an operator app), and a provider's services check receipts
# in-process.
pp_core_add_lib_library(pp_core_net_cert
  SOURCES
    NodeRelayRecords.cpp
    ProviderReceipt.cpp
    RelayCertificate.cpp
    RelayLimits.cpp
    RelayOrigins.cpp
    RelayOwnership.cpp
  PUBLIC_LIBS
    pp_core_error
    pp_core_crypto
    pp_core_people)
include(PpLinkClosure)
include(PpCoreBase)
pp_assert_network_free(pp_core_net_cert REASON "an offline signer links it")

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
