# A consumer that includes only core/people/OwnCards.h and names the account key resolver, as code written against
# 7.24 does: OwnCards.h must still bring the resolver until core's next major (pp-specs programs/dependency-graph
# DG008). CI (build.yml, the consumer job) configures pp-cpp-core's root as an app's build and compiles the file.
#
#   cmake -S cmake/consumers/own-cards -B build-own-cards -G Ninja && cmake --build build-own-cards --target own_cards
cmake_minimum_required(VERSION 3.24)
project(pp_core_own_cards_consumer LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

set(PP_HEADLESS OFF CACHE BOOL "" FORCE)
get_filename_component(_default_dir "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
set(PP_CPP_CORE_DIR "${_default_dir}" CACHE PATH "The pp-cpp-core checkout to add")
add_subdirectory("${PP_CPP_CORE_DIR}" pp-cpp-core)

# Compiled only: the headers are what is checked, so none of core is built.
add_library(own_cards OBJECT own_cards.cpp)
target_link_libraries(own_cards PRIVATE pp_core_people_peers)
