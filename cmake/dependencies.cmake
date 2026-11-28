include(Progress)
include(PpBrowserCapability) # PP_BROWSER_ROOT

set(PP_THIRD_PARTY_DIR "${PP_BROWSER_ROOT}/third_party")

function(pp_require_vendored name)
  if(NOT EXISTS "${PP_THIRD_PARTY_DIR}/${name}/CMakeLists.txt")
    message(FATAL_ERROR
      "Missing vendored dependency '${name}' under third_party/.\n"
      "  Run: ./scripts/vendor/vendor_import.sh")
  endif()
endfunction()

# pp-cpp-core's vendored code: curl here, zlib in libp2p_dependencies.cmake, googletest for the tests.
# An app adds its own (pp-browser: sqlite, opus, the QR libraries) in its own dependencies file.
# JSON document tree comes from FetchContent pp-cpp-common (Value/Object).
# libsodium + ML-KEM/ML-DSA + BoringSSL come from FetchContent pp-cpp-crypto (pinned tag).

# curl is required for headless too (pp-node mesh directory publish — N027).
pp_require_vendored(curl)

# libp2p deps (zlib; aliases pp-cpp-crypto's BoringSSL for curl's TLS)
include(libp2p_dependencies)

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

# libcurl — headless pp-node + GUI (LLM / Brief HTTP)
set(BUILD_CURL_EXE OFF CACHE BOOL "" FORCE)
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
set(CURL_DISABLE_LDAP ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_LDAPS ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_TELNET ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_DICT ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_FILE ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_TFTP ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_RTSP ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_POP3 ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_IMAP ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_SMTP ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_GOPHER ON CACHE BOOL "" FORCE)
set(CURL_DISABLE_MQTT ON CACHE BOOL "" FORCE)
set(CURL_USE_LIBSSH2 OFF CACHE BOOL "" FORCE)
set(CURL_USE_LIBPSL OFF CACHE BOOL "" FORCE)
set(CURL_ZLIB OFF CACHE BOOL "" FORCE)
set(CURL_BROTLI OFF CACHE BOOL "" FORCE)
set(CURL_ZSTD OFF CACHE BOOL "" FORCE)
set(CURL_ENABLE_EXPORT_TARGET OFF CACHE BOOL "" FORCE)
set(USE_LIBIDN2 OFF CACHE BOOL "" FORCE)
# Do not auto-link Homebrew/system nghttp2 (breaks Developer ID / notarized apps).
set(USE_NGHTTP2 OFF CACHE BOOL "" FORCE)
set(USE_NGTCP2 OFF CACHE BOOL "" FORCE)
set(USE_QUICHE OFF CACHE BOOL "" FORCE)
set(USE_OPENSSL_QUIC OFF CACHE BOOL "" FORCE)
# Avoid pkg-config picking Cellar dylibs for optional curl deps.
set(CURL_USE_PKGCONFIG OFF CACHE BOOL "" FORCE)

if(WIN32)
  set(CURL_USE_SCHANNEL ON CACHE BOOL "" FORCE)
elseif(APPLE AND NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
  set(CURL_USE_SECTRANSP ON CACHE BOOL "" FORCE)
else()
  set(CURL_USE_OPENSSL ON CACHE BOOL "" FORCE)
  list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/modules")
  set(HAVE_BORINGSSL TRUE CACHE BOOL "" FORCE)
  set(HAVE_SSL_SET0_WBIO TRUE CACHE BOOL "" FORCE)
  set(HAVE_OPENSSL_SRP FALSE CACHE BOOL "" FORCE)
  set(HAVE_ECH FALSE CACHE BOOL "" FORCE)
  find_package(OpenSSL REQUIRED)
endif()

if(ANDROID)
  set(CURL_CA_BUNDLE "none" CACHE STRING "" FORCE)
  set(CURL_CA_PATH "/system/etc/security/cacerts" CACHE STRING "" FORCE)
elseif(CMAKE_SYSTEM_NAME STREQUAL "iOS")
  set(CURL_CA_BUNDLE "none" CACHE STRING "" FORCE)
  set(CURL_CA_PATH "none" CACHE STRING "" FORCE)
endif()

add_subdirectory("${PP_THIRD_PARTY_DIR}/curl"
                 "${CMAKE_BINARY_DIR}/third_party/curl" EXCLUDE_FROM_ALL)

pp_configure_status("pp-cpp-core third_party ready (pp-cpp-common, pp-cpp-crypto, libp2p, curl)")
