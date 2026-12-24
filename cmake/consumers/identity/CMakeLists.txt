# A consumer of identity alone (cmake/PpCoreIdentity.cmake): pp-cpp-common and pp-cpp-crypto at this repository's
# pins, then identity, and a program that links it. CI (build.yml, the build job's "Identity alone" step) builds and
# runs it, and fails if pp-cpp-mesh-types or curl was fetched.
#
#   cmake -S cmake/consumers/identity -B build-identity -G Ninja && cmake --build build-identity
#   ctest --test-dir build-identity
cmake_minimum_required(VERSION 3.24)
get_filename_component(_pp_core_root "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${_pp_core_root}/cmake")
include(CompilerCache)
pp_configure_compiler_cache()
project(pp-core-identity-alone LANGUAGES CXX C)
pp_finalize_compiler_cache()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL" CACHE STRING "MSVC runtime library" FORCE)
  add_compile_definitions(NOMINMAX _WIN32_WINNT=0x0601)
  add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:/utf-8>")
endif()

include(PpPins)
include(PpCppCommon)
include(PpCppCrypto)

enable_testing()
include(PpCoreIdentity)

# Links every identity object a program reaches: a symbol identity takes from outside its floor fails here.
add_executable(identity_alone identity_alone.cpp)
target_link_libraries(identity_alone PRIVATE pp_core_identity)
add_test(NAME identity_alone COMMAND identity_alone)
