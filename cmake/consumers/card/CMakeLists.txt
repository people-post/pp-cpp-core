# A consumer of the card alone (cmake/PpCoreCard.cmake), as the ledger's client is: pp-cpp-common and pp-cpp-crypto
# at this repository's pins, then the card and its tests. CI (build.yml, the build job's "The card alone" step) builds
# and runs it, and fails if pp-cpp-mesh-types or curl was fetched.
#
#   cmake -S cmake/consumers/card -B build-card -G Ninja && cmake --build build-card && ctest --test-dir build-card
cmake_minimum_required(VERSION 3.24)
get_filename_component(_pp_core_root "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${_pp_core_root}/cmake")
include(CompilerCache)
pp_configure_compiler_cache()
project(pp-core-card-alone LANGUAGES CXX C)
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
set(PP_CORE_CARD_BUILD_TESTS ON)
include(PpCoreCard)

# The card's folder is added EXCLUDE_FROM_ALL, as in any consumer: build it, its tests and its fuzz target's seed replay
# by default here.
add_custom_target(card_alone ALL DEPENDS pp_core_people_card pp_core_people_card_test pp_core_fuzz_shared_file)
