# The card and the shared files (pp-specs contracts/sharing; programs/cards SC010): the card's codec, the shared files'
# envelope and the certificate file. Narrow: pp-cpp-common, pp-cpp-crypto and this repo's crypto, no network code
# (checked here at configure) and nothing else of people, so the ledger's client and a node link it alone. Its tests
# link this target alone.
pp_core_add_lib_library(pp_core_people_card
  SOURCES
    Card.cpp
    CardView.cpp
    SharedFile.cpp
  PUBLIC_LIBS
    pp_core_error
    pp_core_crypto
    pp_crypto)
include(PpLinkClosure)
pp_assert_network_free(pp_core_people_card REASON "the ledger's client and an offline signer link it")

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
