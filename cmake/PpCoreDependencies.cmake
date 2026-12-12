# pp-cpp-core's own vendored code, from its third_party/ wherever this repo is (its own build, or an app that pins it).
# An app's own (e.g. SQLite, Opus, the QR libraries) is in the app's dependencies file, which includes this.
include_guard(GLOBAL)
include(Progress)
get_filename_component(PP_CORE_THIRD_PARTY_DIR "${CMAKE_CURRENT_LIST_DIR}/../third_party" ABSOLUTE)

function(pp_core_require_vendored name)
  if(NOT EXISTS "${PP_CORE_THIRD_PARTY_DIR}/${name}/CMakeLists.txt")
    message(FATAL_ERROR
      "Missing vendored dependency '${name}' under third_party/.\n"
      "  pp-cpp-core's third_party/ is incomplete")
  endif()
endfunction()

# curl here (this repository's own, built against pp-cpp-crypto's BoringSSL); zlib and, with the tests, googletest are
# pp-cpp-third-party's (cmake/PpPins.cmake; googletest in PpCoreTesting.cmake).
# JSON document tree comes from FetchContent pp-cpp-common (Value/Object).
# libsodium + ML-KEM/ML-DSA + BoringSSL come from FetchContent pp-cpp-crypto (pinned tag).

# curl is required for headless too (a node publishes to the mesh directory).
pp_core_require_vendored(curl)


# zlib is pp-cpp-third-party's (pp-specs cpp-source-layout CS020), unless the build already has one (another vendored
# library's, or the consumer's find_package(ZLIB)): the order libraries are added in does not matter.
# Only that library's module (pp-cpp-third-party v1.1.0+): no googletest or SQLite comes with it.
if(NOT TARGET ZLIB::ZLIB AND NOT TARGET zlibstatic AND NOT TARGET zlib)
  pp_pin_make_available(pp-cpp-third-party FILES_ONLY)
  pp_pin_source_dir(pp-cpp-third-party _pp_core_third_party)
  include("${_pp_core_third_party}/cmake/PpThirdPartyZlib.cmake")
endif()
if(NOT TARGET ZLIB::ZLIB)
  if(TARGET zlibstatic)
    add_library(ZLIB::ZLIB ALIAS zlibstatic)
  elseif(TARGET zlib)
    add_library(ZLIB::ZLIB ALIAS zlib)
  else()
    message(FATAL_ERROR "pp-cpp-core: no zlib (ZLIB::ZLIB) after adding pp-cpp-third-party")
  endif()
endif()

# --- BoringSSL (pp-cpp-crypto's; curl's TLS on Linux, Android and iOS; Windows uses Schannel, macOS SecureTransport) ---
# curl takes it by its own targets (ssl, crypto) through cmake/modules/FindOpenSSL.cmake, which only curl's folder sees;
# no OpenSSL:: name is defined here (pp-specs cpp-source-layout CS015).
if(NOT TARGET crypto OR NOT TARGET ssl OR NOT PP_CRYPTO_BORINGSSL_INCLUDE_DIR)
  message(FATAL_ERROR "pp-cpp-crypto did not define BoringSSL (targets crypto / ssl); include PpCppCrypto first")
endif()

# libcurl (headless node + GUI: LLM / org backend HTTP). In a function: its settings are plain variables that reach only
# curl's folder (CMP0077 / CMP0126: its option() and set(CACHE) honour them), never the consumer's scope or cache (CS018).
function(_pp_core_add_curl)
  set(CMAKE_POLICY_DEFAULT_CMP0077 NEW)
  set(CMAKE_POLICY_DEFAULT_CMP0126 NEW)
  # Silence cmake_minimum_required deprecation warnings from the older vendored curl on CMake 3.29+.
  if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.29")
    set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
  endif()
  set(BUILD_SHARED_LIBS OFF)
  set(BUILD_TESTING OFF)
  set(BUILD_CURL_EXE OFF)
  foreach(_off LDAP LDAPS TELNET DICT FILE TFTP RTSP POP3 IMAP SMTP GOPHER MQTT)
    set(CURL_DISABLE_${_off} ON)
  endforeach()
  set(CURL_USE_LIBSSH2 OFF)
  set(CURL_USE_LIBPSL OFF)
  set(CURL_ZLIB OFF)
  set(CURL_BROTLI OFF)
  set(CURL_ZSTD OFF)
  set(CURL_ENABLE_EXPORT_TARGET OFF)
  set(USE_LIBIDN2 OFF)
  # Do not auto-link Homebrew/system nghttp2 (breaks Developer ID / notarized apps).
  set(USE_NGHTTP2 OFF)
  set(USE_NGTCP2 OFF)
  set(USE_QUICHE OFF)
  set(USE_OPENSSL_QUIC OFF)
  # Avoid pkg-config picking Cellar dylibs for optional curl deps.
  set(CURL_USE_PKGCONFIG OFF)

  if(WIN32)
    set(CURL_USE_SCHANNEL ON)
  elseif(APPLE AND NOT CMAKE_SYSTEM_NAME STREQUAL "iOS")
    set(CURL_USE_SECTRANSP ON)
  else()
    set(CURL_USE_OPENSSL ON)
    list(APPEND CMAKE_MODULE_PATH "${PP_CORE_ROOT}/cmake/modules")
    set(HAVE_BORINGSSL TRUE)
    set(HAVE_SSL_SET0_WBIO TRUE)
    set(HAVE_OPENSSL_SRP FALSE)
    set(HAVE_ECH FALSE)
    find_package(OpenSSL REQUIRED)
  endif()

  if(ANDROID)
    set(CURL_CA_BUNDLE "none")
    set(CURL_CA_PATH "/system/etc/security/cacerts")
  elseif(CMAKE_SYSTEM_NAME STREQUAL "iOS")
    set(CURL_CA_BUNDLE "none")
    set(CURL_CA_PATH "none")
  endif()

  add_subdirectory("${PP_CORE_THIRD_PARTY_DIR}/curl" "${CMAKE_CURRENT_BINARY_DIR}/third_party/curl" EXCLUDE_FROM_ALL)
  # curl consumes these CMake sentinels; neither is a usable runtime certificate path.
  file(STRINGS "${CMAKE_CURRENT_BINARY_DIR}/third_party/curl/lib/curl_config.h" _invalid_ca_paths
    REGEX "^#define CURL_CA_(BUNDLE|PATH) \"(none|auto)\"")
  if(_invalid_ca_paths)
    message(FATAL_ERROR "curl generated literal CA sentinel paths: ${_invalid_ca_paths}")
  endif()
endfunction()
_pp_core_add_curl()

pp_configure_status("pp-cpp-core dependencies ready (zlib, curl)")
