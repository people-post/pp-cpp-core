# A capabilities build without an app's GUI: this repo's own root, and an app's roots that build capabilities on their
# own (an app's capabilities/ folder, a node's root).
# Included right after the root's project(). The root sets PP_CAPABILITIES_DEFAULT and PP_APP_ROOT; an app with
# capabilities of its own above these five also sets PP_CAPABILITIES_DIR (its capabilities/ folder),
# PP_CAPABILITY_ORDER_EXTRA with their PP_CAPABILITY_BELOW_<name>, and PP_CAPABILITIES_APP_MODULES (cmake modules
# included before the folders are added, which read PP_CAPABILITIES_BUILT: what it builds for them, e.g. a library
# one of its capabilities links). These five always come from this repo's capabilities/.
get_filename_component(PP_CORE_CAPABILITIES_DIR "${CMAKE_CURRENT_LIST_DIR}/../capabilities" ABSOLUTE)
set(PP_CORE_CAPABILITIES base product people payment net)
if(NOT DEFINED PP_CAPABILITIES_DIR)
  set(PP_CAPABILITIES_DIR "${PP_CORE_CAPABILITIES_DIR}")
endif()
if(NOT DEFINED PP_APP_ROOT)
  set(PP_APP_ROOT "${CMAKE_SOURCE_DIR}")
endif()

# A capability's folder: this repo's for its five, the app's for the rest.
function(pp_capability_dir name out)
  if(name IN_LIST PP_CORE_CAPABILITIES)
    set(${out} "${PP_CORE_CAPABILITIES_DIR}/${name}" PARENT_SCOPE)
  else()
    set(${out} "${PP_CAPABILITIES_DIR}/${name}" PARENT_SCOPE)
  endif()
endfunction()

# The version the build names (capabilities/product's pp_core_product), as the app's root sets it: from the
# command line, else the app's default in its CMakeLists.txt.
if(NOT DEFINED PP_VERSION)
  file(STRINGS "${PP_APP_ROOT}/CMakeLists.txt" _pp_version_line
       REGEX "^set\\(PP_VERSION \"[^\"]+\"" LIMIT_COUNT 1)
  string(REGEX REPLACE "^set\\(PP_VERSION \"([^\"]+)\".*" "\\1" _pp_version "${_pp_version_line}")
  set(PP_VERSION "${_pp_version}" CACHE STRING "Numeric application version")
endif()
if(NOT DEFINED PP_RELEASE_VERSION OR PP_RELEASE_VERSION STREQUAL "")
  set(PP_RELEASE_VERSION "${PP_VERSION}")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
pp_finalize_compiler_cache()
# The build type is the root's: this module sets none (pp-specs cpp-source-layout CS018).

# What each capability builds on: the capability order. check_capability_edges.py holds this table to its own
# (ALLOWED), so the two cannot drift.
set(PP_CAPABILITY_BELOW_base "")
# The headless product base the apps use: only apps include it; no capability builds on it.
set(PP_CAPABILITY_BELOW_product base)
set(PP_CAPABILITY_BELOW_people base)
# Payment promises every paid service uses (over people: the signer, the counterparty's trust).
set(PP_CAPABILITY_BELOW_payment base people)
# The backend client, over payment too: a paid relay's offer, quote and payment request (RelayPayment.h).
set(PP_CAPABILITY_BELOW_net base people payment)
# The folders in the order a capability's targets need the ones below it defined first (an app's own after these).
set(_pp_order ${PP_CORE_CAPABILITIES} ${PP_CAPABILITY_ORDER_EXTRA})

set(PP_CAPABILITIES "${PP_CAPABILITIES_DEFAULT}" CACHE STRING "The capabilities to build, with everything below them (;-list)")
set(_pp_built "")
foreach(_pp_cap IN LISTS PP_CAPABILITIES)
  if(NOT _pp_cap IN_LIST _pp_order)
    message(FATAL_ERROR "PP_CAPABILITIES: no capability '${_pp_cap}' (capabilities: ${_pp_order})")
  endif()
  list(APPEND _pp_built ${_pp_cap} ${PP_CAPABILITY_BELOW_${_pp_cap}})
endforeach()

include(Platform)
include(PpCoreWarnings)
include(PpCoreCapability)
# Every helper this repository defines, loaded once and unconditionally (cpp-source-layout CS007): no folder relies on
# another having loaded a module first, whatever is on (v1.0.0 defined pp_core_add_foundation_library only with the
# tests on). Folders may still include one for readability.
include(PpCoreBase)
include(PpCoreDomain)
include(PpCoreTesting)
include(PpLinkClosure)
include(PpPins)
include(PpCppCommon)
include(PpCppCrypto)
include(PpCppMeshTypes)

# The capabilities' unit and in-process tests: PP_CORE_BUILD_TESTS, on by default in a top-level build (this repo's,
# or an app's that includes this module), off inside another project's (CS014). PP_BUILD_TESTS, its former name, is
# read for one release.
# PP_CORE_TESTING is the testing setup those tests run on, and a consumer's tests can too: googletest, the pp-specs
# vectors (PP_SPECS_VECTORS_DIR), the modules' testing/ kits (pp_core_net_testing, pp_core_people_testing) and
# PP_BUILD_TESTS, which every test folder reads, this repo's and a consumer's. It follows PP_CORE_BUILD_TESTS unless set:
# a consumer whose own tests use it, without running this repo's (each repository runs its own tests), sets
# PP_CORE_TESTING ON and PP_CORE_BUILD_TESTS OFF.
if(DEFINED PP_BUILD_TESTS AND NOT DEFINED PP_CORE_BUILD_TESTS)
  message(DEPRECATION "PP_BUILD_TESTS is now PP_CORE_BUILD_TESTS")
  set(_pp_core_tests_default ${PP_BUILD_TESTS})
else()
  set(_pp_core_tests_default ${PROJECT_IS_TOP_LEVEL})
endif()
option(PP_CORE_BUILD_TESTS "Build the capabilities' unit and in-process tests" ${_pp_core_tests_default})
option(PP_CORE_TESTING "The testing setup: googletest, pp-specs vectors, testing/ kits (PP_BUILD_TESTS)"
       ${PP_CORE_BUILD_TESTS})
if(PP_CORE_BUILD_TESTS AND NOT PP_CORE_TESTING)
  message(FATAL_ERROR "pp-cpp-core: PP_CORE_BUILD_TESTS needs PP_CORE_TESTING (the setup its tests run on)")
endif()
set(PP_BUILD_TESTS ${PP_CORE_TESTING})
include(PpCoreDependencies)
set(PP_CAPABILITIES_BUILT ${_pp_built})
foreach(_pp_module IN LISTS PP_CAPABILITIES_APP_MODULES)
  include(${_pp_module})
endforeach()
find_package(Threads REQUIRED)
if(PP_BUILD_TESTS)
  include(PpCoreTesting)
  include(PpSpecs) # the shared vectors the tests read, at the pinned tag (PP_SPECS_VECTORS_DIR)
  enable_testing()
  pp_core_enable_googletest()
endif()

# src/core/<module>/ for each capability this configure builds (CS005). base is several modules.
set(_pp_modules_base types base error runtime diagnostics sockets tls crypto)
set(_pp_modules_product product)
set(_pp_modules_people directory people)
set(_pp_modules_payment payment)
set(_pp_modules_net net)

set(_pp_folders "")
set(_pp_module_srcs "")
foreach(_pp_cap IN LISTS _pp_order)
  if(_pp_cap IN_LIST _pp_built)
    foreach(_pp_mod IN LISTS _pp_modules_${_pp_cap})
      set(_pp_dir "${PP_CORE_ROOT}/src/core/${_pp_mod}")
      add_subdirectory("${_pp_dir}" "${CMAKE_CURRENT_BINARY_DIR}/core/${_pp_mod}")
      list(APPEND _pp_module_srcs "${_pp_dir}")
    endforeach()
    list(APPEND _pp_folders ${_pp_cap})
  endif()
endforeach()
message(STATUS "pp-capabilities: ${PP_CAPABILITIES} — building ${_pp_folders}")

# Nothing above the chosen capabilities is here, so a target that links a pp_* name this configure does not define
# links something above it (or a typo): fail now, not as a missing -l at link time.
function(pp_capabilities_check_links dir)
  get_property(_targets DIRECTORY "${dir}" PROPERTY BUILDSYSTEM_TARGETS)
  foreach(_t IN LISTS _targets)
    get_target_property(_type ${_t} TYPE)
    set(_libs "")
    if(NOT _type STREQUAL "INTERFACE_LIBRARY")
      get_target_property(_direct ${_t} LINK_LIBRARIES)
      if(_direct)
        list(APPEND _libs ${_direct})
      endif()
    endif()
    get_target_property(_iface ${_t} INTERFACE_LINK_LIBRARIES)
    if(_iface)
      list(APPEND _libs ${_iface})
    endif()
    foreach(_l IN LISTS _libs)
      if(_l MATCHES "^pp_" AND NOT TARGET ${_l})
        message(FATAL_ERROR "${_t} links ${_l}, which is not in this build: it is above ${PP_CAPABILITIES}, "
                            "or not a target (capabilities use only those below them)")
      endif()
    endforeach()
  endforeach()
  get_property(_subdirs DIRECTORY "${dir}" PROPERTY SUBDIRECTORIES)
  foreach(_d IN LISTS _subdirs)
    pp_capabilities_check_links("${_d}")
  endforeach()
endfunction()
foreach(_pp_dir IN LISTS _pp_module_srcs)
  pp_capabilities_check_links("${_pp_dir}")
endforeach()

