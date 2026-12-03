# pp-cpp-core (people-post, capability-repos CR027): the capabilities every app builds on — base, product, people, net,
# node — with their gate, tests and contracts. An app adds the folders it picks (capabilities/<name>) and this cmake/
# to its module path; this root builds them on their own, for this repo's CI:
#
#   cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
#   cmake --build build -j
#   ctest --test-dir build -j
#
# -DPP_CAPABILITIES=<names> builds fewer (each with what is below it). Linux, macOS and Windows.
cmake_minimum_required(VERSION 3.24)

set(_pp_root "${CMAKE_CURRENT_SOURCE_DIR}")
list(APPEND CMAKE_MODULE_PATH "${_pp_root}/cmake")
include(CompilerCache)
pp_core_configure_compiler_cache()

if(CMAKE_HOST_APPLE AND NOT CMAKE_SYSTEM_NAME MATCHES "iOS|Android")
  set(PP_BROWSER_MACOS_DEPLOYMENT_TARGET "14.0" CACHE STRING "Minimum macOS version (CMAKE_OSX_DEPLOYMENT_TARGET)")
  if(NOT CMAKE_OSX_DEPLOYMENT_TARGET)
    set(CMAKE_OSX_DEPLOYMENT_TARGET "${PP_BROWSER_MACOS_DEPLOYMENT_TARGET}" CACHE STRING
      "Minimum macOS version for linked binaries" FORCE)
  endif()
  project(pp-cpp-core VERSION 1.1.0 LANGUAGES CXX C OBJCXX)
else()
  project(pp-cpp-core VERSION 1.1.0 LANGUAGES CXX C)
endif()
if(CMAKE_SYSTEM_NAME MATCHES "iOS|Android")
  message(FATAL_ERROR "pp-cpp-core builds on its own on the desktop systems: build ${CMAKE_SYSTEM_NAME} through an app")
endif()

if(MSVC)
  # As pp-browser's root: the default (/MD) CRT for every library, no windows.h min/max macros, Windows 7+, and
  # UTF-8 sources (without /utf-8, MSVC on a non-English Windows reads them in the local code page: C4819).
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL" CACHE STRING "MSVC runtime library" FORCE)
  add_compile_definitions(NOMINMAX _WIN32_WINNT=0x0601)
  add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:/utf-8>")
endif()

# Headless by default: nothing here draws (an app's GUI, and media's devices, are the app's). OFF configures what an
# app's build adds (the non-headless modules, e.g. people's peers), which CI checks too (cpp-source-layout CS010).
set(PP_BROWSER_HEADLESS ON CACHE BOOL "pp-cpp-core is headless (OFF: what an app's build adds)")
# The version an app's build names (capabilities/product); here, for the tests, a placeholder.
set(PP_BROWSER_VERSION "0.0.0" CACHE STRING "The app's version (an app passes its own)")
set(PP_CAPABILITIES_DEFAULT "product;node")
set(PP_APP_ROOT "${_pp_root}")
include(PpCapabilitiesRoot)
