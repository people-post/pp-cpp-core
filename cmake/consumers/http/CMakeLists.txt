# A consumer of HTTP alone (cmake/PpCoreHttp.cmake): pp_core_http with nothing else of pp-cpp-core, as a server or a
# tool that needs HTTP only builds it. CI (build.yml, the build job's "HTTP alone" step) builds it and runs its test,
# a loopback round trip, and fails if anything was fetched.
#
#   cmake -S cmake/consumers/http -B build-http -G Ninja && cmake --build build-http && ctest --test-dir build-http
cmake_minimum_required(VERSION 3.24)
get_filename_component(_pp_core_root "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${_pp_core_root}/cmake")
include(CompilerCache)
pp_configure_compiler_cache()
project(pp-core-http-alone LANGUAGES CXX C)
pp_finalize_compiler_cache()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(PpCoreHttp)

enable_testing()
add_executable(http_alone_test http_alone_test.cpp)
target_link_libraries(http_alone_test PRIVATE pp::http)
add_test(NAME http_alone_test COMMAND http_alone_test)

add_executable(http_server_limits_test http_server_limits_test.cpp)
target_link_libraries(http_server_limits_test PRIVATE pp::http)
add_test(NAME http_server_limits_test COMMAND http_server_limits_test)

add_executable(http_server_defaults_test http_server_defaults_test.cpp)
target_link_libraries(http_server_defaults_test PRIVATE pp::http)
add_test(NAME http_server_defaults_test COMMAND http_server_defaults_test)
