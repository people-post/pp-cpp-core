# A project outside pp that adds pp-cpp-core's root (docs/BUILD.md) after its own googletest and zlib, as such a
# project would (pp-specs cpp-source-layout CS013, CS019). CI configures it and builds core's base targets: core keeps
# the consumer's googletest and zlib, builds none of its tests, and sets no build type.
#
#   cmake -S cmake/consumers/basic -B build-consumer [-DPP_CPP_CORE_DIR=<checkout>]

cmake_minimum_required(VERSION 3.24)
project(pp_core_consumer LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

# The consumer's own googletest and zlib, there before pp-cpp-core.
include(FetchContent)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
FetchContent_Declare(googletest GIT_REPOSITORY https://github.com/google/googletest.git GIT_TAG v1.14.0)
FetchContent_Declare(zlib GIT_REPOSITORY https://github.com/madler/zlib.git GIT_TAG v1.3.1)
FetchContent_MakeAvailable(googletest zlib)
get_target_property(_consumer_gtest_dir gtest SOURCE_DIR)
get_target_property(_consumer_zlib_dir zlibstatic SOURCE_DIR)

# The consumer's own OpenSSL, when the machine has one: it keeps the OpenSSL:: names (core's curl uses BoringSSL).
find_package(OpenSSL QUIET)

get_filename_component(_default_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(PP_CPP_CORE_DIR "${_default_dir}" CACHE PATH "The pp-cpp-core checkout to add")
add_subdirectory("${PP_CPP_CORE_DIR}" pp-cpp-core)

if(PP_BUILD_TESTS OR TARGET pp_core_base_test)
  message(FATAL_ERROR "pp-cpp-core built its tests inside another project's build")
endif()
get_target_property(_gtest_dir gtest SOURCE_DIR)
if(NOT _gtest_dir STREQUAL _consumer_gtest_dir)
  message(FATAL_ERROR "pp-cpp-core replaced the consumer's googletest")
endif()
get_target_property(_zlib_dir zlibstatic SOURCE_DIR)
if(NOT _zlib_dir STREQUAL _consumer_zlib_dir)
  message(FATAL_ERROR "pp-cpp-core replaced the consumer's zlib")
endif()

if(OpenSSL_FOUND)
  get_target_property(_ssl_location OpenSSL::SSL IMPORTED_LOCATION)
  if(NOT _ssl_location)
    message(FATAL_ERROR "OpenSSL::SSL is not the consumer's OpenSSL any more")
  endif()
endif()
if(TARGET OpenSSL::SSL AND NOT OpenSSL_FOUND)
  message(FATAL_ERROR "pp-cpp-core defined OpenSSL::SSL")
endif()

add_custom_target(core_from_consumer ALL DEPENDS pp_core_base pp_core_diagnostics)
