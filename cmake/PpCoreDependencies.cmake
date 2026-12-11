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

# curl and zlib here; googletest in PpCoreTesting.cmake.
# JSON document tree comes from FetchContent pp-cpp-common (Value/Object).
# libsodium + ML-KEM/ML-DSA + BoringSSL come from FetchContent pp-cpp-crypto (pinned tag).

# curl is required for headless too (a node publishes to the mesh directory).
pp_core_require_vendored(curl)

# zlib, and pp-cpp-crypto's BoringSSL under the names curl's TLS looks for
function(pp_core_add_vendored name)
  pp_core_require_vendored(${name})
  add_subdirectory(
    "${PP_CORE_THIRD_PARTY_DIR}/${name}"
    "${CMAKE_BINARY_DIR}/third_party/${name}"
    EXCLUDE_FROM_ALL)
endfunction()

# BoringSSL comes from pp-cpp-crypto (the link AEAD's engine); curl's FindOpenSSL takes these aliases.
function(pp_core_alias_boringssl)
  if(NOT TARGET crypto OR NOT TARGET ssl OR NOT PP_CRYPTO_BORINGSSL_INCLUDE_DIR)
    message(FATAL_ERROR "pp-cpp-crypto did not define BoringSSL (targets crypto / ssl); include PpCppCrypto first")
  endif()
  if(NOT TARGET OpenSSL::Crypto)
    add_library(OpenSSL::Crypto ALIAS crypto)
  endif()
  if(NOT TARGET OpenSSL::SSL)
    add_library(OpenSSL::SSL ALIAS ssl)
  endif()
endfunction()

# Silence cmake_minimum_required deprecation warnings from older vendored deps on CMake 3.29+.
if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.29")
  set(CMAKE_POLICY_VERSION_MINIMUM 3.5)
endif()

set(PACKAGE_MANAGER vendored CACHE STRING "Dependency manager for qdrvm libs" FORCE)

# --- zlib (curl / FreeType reuse) ---
# A zlib the build already has (another vendored library's, or the consumer's find_package(ZLIB)) is reused, so the
# order libraries are added in does not matter; that zlib carries its own include directories.
set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
if(NOT TARGET ZLIB::ZLIB AND NOT TARGET zlibstatic AND NOT TARGET zlib)
  pp_core_add_vendored(zlib)
  target_include_directories(zlib PUBLIC
    "$<BUILD_INTERFACE:${PP_CORE_THIRD_PARTY_DIR}/zlib>"
    "$<BUILD_INTERFACE:${CMAKE_BINARY_DIR}/third_party/zlib>")
endif()
if(NOT TARGET ZLIB::ZLIB)
  if(TARGET ZLIB::zlib)
    add_library(ZLIB::ZLIB ALIAS ZLIB::zlib)
  elseif(TARGET zlibstatic)
    add_library(ZLIB::ZLIB ALIAS zlibstatic)
  elseif(TARGET zlib)
    add_library(ZLIB::ZLIB ALIAS zlib)
  else()
    message(FATAL_ERROR "ZLIB target not found after vendoring zlib")
  endif()
endif()

# --- BoringSSL (pp-cpp-crypto's; curl's TLS on Linux, Android and iOS; Windows uses Schannel, macOS SecureTransport) ---
pp_core_alias_boringssl()

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

# libcurl — headless node + GUI (LLM / org backend HTTP)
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

add_subdirectory("${PP_CORE_THIRD_PARTY_DIR}/curl"
                 "${CMAKE_BINARY_DIR}/third_party/curl" EXCLUDE_FROM_ALL)

pp_configure_status("pp-cpp-core third_party ready (zlib, curl)")
