pp_browser_add_foundation_library(pp_foundation_error
  SOURCES AppError.cpp
  PUBLIC_LIBS pp_pbr_common)

# curl's result codes as network errors: only code that makes HTTP calls links it, so the rest of the base links no
# curl (pp_lib_net_certificate's closure is network-free: an offline signer links it, cmake/PpLinkClosure.cmake).
pp_browser_add_foundation_library(pp_foundation_curl_error
  SOURCES CurlNetworkError.cpp
  PUBLIC_LIBS pp_foundation_error
  PRIVATE_LIBS CURL::libcurl)

if(PP_BROWSER_BUILD_TESTS)
  add_subdirectory(tests)
endif()
