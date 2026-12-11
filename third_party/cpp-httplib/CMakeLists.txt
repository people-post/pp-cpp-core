# cpp-httplib 0.32, pp's fork (README.md): HTTP/1.1 server and client, and WebSockets, as one static library,
# pp_core_http. Plain HTTP by default; PP_CORE_HTTP_TLS (TLS with pp-cpp-crypto's BoringSSL) and PP_CORE_HTTP_ZLIB
# (gzip content encoding) turn the gates on, as public definitions, so every user of the target sees the same build.
# It needs nothing else of pp-cpp-core (cmake/PpCoreHttp.cmake adds it alone).

option(PP_CORE_HTTP_TLS "pp_core_http: HTTPS and WSS with pp-cpp-crypto's BoringSSL (targets ssl, crypto)" OFF)
option(PP_CORE_HTTP_ZLIB "pp_core_http: gzip content encoding (target ZLIB::ZLIB)" OFF)

add_library(pp_core_http STATIC core.cc ssl.cc ws.cc)
add_library(pp::http ALIAS pp_core_http)
# SYSTEM: its headers do not trigger the users' warnings. C++17 at least, which the fork needs.
target_include_directories(pp_core_http SYSTEM PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>")
target_compile_features(pp_core_http PUBLIC cxx_std_17)
# Upstream's own code: its warnings never fail a -Werror build.
if(MSVC)
  target_compile_options(pp_core_http PRIVATE /W0 /WX-)
else()
  target_compile_options(pp_core_http PRIVATE -w)
endif()
find_package(Threads REQUIRED)
target_link_libraries(pp_core_http PUBLIC Threads::Threads)
if(WIN32)
  target_link_libraries(pp_core_http PUBLIC ws2_32)
endif()

if(PP_CORE_HTTP_TLS)
  # pp-cpp-crypto's BoringSSL, by its own targets: no OpenSSL:: name is claimed (pp-specs cpp-source-layout CS015).
  if(NOT TARGET ssl OR NOT TARGET crypto OR NOT PP_CRYPTO_BORINGSSL_INCLUDE_DIR)
    message(FATAL_ERROR "pp_core_http: PP_CORE_HTTP_TLS needs pp-cpp-crypto's BoringSSL (targets ssl, crypto); "
                        "add pp-cpp-crypto first")
  endif()
  target_compile_definitions(pp_core_http PUBLIC CPPHTTPLIB_OPENSSL_SUPPORT)
  target_link_libraries(pp_core_http PUBLIC ssl crypto)
  if(WIN32)
    target_link_libraries(pp_core_http PUBLIC crypt32)
  endif()
endif()

if(PP_CORE_HTTP_ZLIB)
  if(NOT TARGET ZLIB::ZLIB)
    message(FATAL_ERROR "pp_core_http: PP_CORE_HTTP_ZLIB needs a ZLIB::ZLIB target (pp-cpp-third-party's, say)")
  endif()
  target_compile_definitions(pp_core_http PUBLIC CPPHTTPLIB_ZLIB_SUPPORT)
  target_link_libraries(pp_core_http PUBLIC ZLIB::ZLIB)
endif()
