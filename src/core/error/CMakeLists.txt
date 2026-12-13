include(PpCoreCapability)
include(PpCoreBase)
pp_core_capability(base)

pp_core_add_foundation_library(pp_core_error
  SOURCES AppError.cpp
  PUBLIC_LIBS pp_core_base)

# curl's result codes as network errors: only code that makes HTTP calls links it, so the rest of the base links no
# curl (pp_core_net_cert's closure is network-free: an offline signer links it, cmake/PpLinkClosure.cmake). Not
# defined for the card alone (cmake/PpCoreCard.cmake), which has no curl.
if(NOT PP_CORE_CARD_ALONE)
  pp_core_add_foundation_library(pp_core_error_curl
    SOURCES CurlNetworkError.cpp
    PUBLIC_LIBS pp_core_error
    PRIVATE_LIBS CURL::libcurl)
endif()

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
