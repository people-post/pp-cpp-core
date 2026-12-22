# A consumer of HTTP with TLS (cmake/PpCoreHttp.cmake, PP_CORE_HTTP_TLS ON): pp_core_http on pp-cpp-crypto's BoringSSL
# at this repository's pins, as a host that serves HTTPS with its operator's certificate builds it. CI (build.yml, the
# build job's "HTTP with TLS" step) builds it and runs its test: an HTTPS round trip on a certificate made in memory,
# checked by pp::http's own client, and the server limits (ServerConfig) over TLS: 431, 413 and 408.
#
#   cmake -S cmake/consumers/http-tls -B build-http-tls -G Ninja && cmake --build build-http-tls \
#     && ctest --test-dir build-http-tls
cmake_minimum_required(VERSION 3.24)
get_filename_component(_pp_core_root "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${_pp_core_root}/cmake")
include(CompilerCache)
pp_configure_compiler_cache()
project(pp-core-http-tls LANGUAGES CXX C)
pp_finalize_compiler_cache()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL" CACHE STRING "MSVC runtime library" FORCE)
  add_compile_definitions(NOMINMAX)
  add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:/utf-8>")
endif()

include(PpPins)
include(PpCppCommon)
include(PpCppCrypto)

# A public definition on pp_core_http: every target in this build that links it gets TLS (README.md).
set(PP_CORE_HTTP_TLS ON)
include(PpCoreHttp)

enable_testing()
add_executable(http_tls_test http_tls_test.cpp)
target_link_libraries(http_tls_test PRIVATE pp::http ssl crypto)
add_test(NAME http_tls_test COMMAND http_tls_test)
