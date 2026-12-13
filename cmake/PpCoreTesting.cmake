include(GoogleTest)
include(PpCoreCapability) # PP_CORE_ROOT

function(pp_core_enable_googletest)
  if(TARGET GTest::gtest)
    return()
  endif()

  # pp-cpp-third-party's googletest (pp-specs cpp-source-layout CS020), at its pin (cmake/PpPins.cmake): that module
  # alone.
  pp_pin_make_available(pp-cpp-third-party FILES_ONLY)
  pp_pin_source_dir(pp-cpp-third-party _pp_core_third_party)
  include("${_pp_core_third_party}/cmake/PpThirdPartyGoogletest.cmake")
  if(NOT TARGET GTest::gtest)
    message(FATAL_ERROR "pp-cpp-core: no googletest (GTest::gtest) after adding pp-cpp-third-party")
  endif()
endfunction()

# The one way a test folder comes in (cpp-source-layout CS008): added only with the tests on, so a configure with them
# off (an app's release and phone builds) never meets a test target. scripts/check/check_test_subdirs.py refuses a bare
# add_subdirectory(... tests).
function(pp_add_test_subdirectory dir)
  if(PP_BUILD_TESTS)
    add_subdirectory(${dir} ${ARGN})
  endif()
endfunction()

# One of this repository's own test folders: added with its tests on (PP_CORE_BUILD_TESTS), not merely with the
# testing setup a consumer's tests use (PP_CORE_TESTING, PP_BUILD_TESTS). A consumer's folders use
# pp_add_test_subdirectory.
function(pp_core_add_own_test_subdirectory dir)
  if(PP_BUILD_TESTS AND PP_CORE_BUILD_TESTS)
    add_subdirectory(${dir} ${ARGN})
  endif()
endfunction()

# Layer CMakeLists register colocated test dirs; root adds them after libs exist.
# Base and feature modules may also add tests/ directly from their CMakeLists.
function(pp_core_register_tests)
  foreach(subdir ${ARGN})
    set_property(GLOBAL APPEND PROPERTY PP_REGISTERED_TEST_DIRS
      "${CMAKE_CURRENT_SOURCE_DIR}/${subdir}")
  endforeach()
endfunction()

function(pp_core_add_registered_tests)
  get_property(_pp_test_dirs GLOBAL PROPERTY PP_REGISTERED_TEST_DIRS)
  foreach(_abs ${_pp_test_dirs})
    file(RELATIVE_PATH _rel "${CMAKE_SOURCE_DIR}" "${_abs}")
    add_subdirectory("${_rel}")
  endforeach()
endfunction()

# pp_capability_<name>_tests, one capability's test executables (cpp-source-layout CS009): the first test of a
# capability makes the target and each later one joins it, so a test an app adds after pp-cpp-core's folders is in it
# too. A repository's own gtest helper calls this for a test in a capability folder (PP_CAPABILITY set).
function(pp_capability_add_test executable_target)
  if(NOT PP_CAPABILITY)
    return()
  endif()
  set(_pp_target pp_capability_${PP_CAPABILITY}_tests)
  if(NOT TARGET ${_pp_target})
    add_custom_target(${_pp_target})
  endif()
  add_dependencies(${_pp_target} ${executable_target})
endfunction()

function(pp_core_add_gtest executable_target)
  set(one_value_args WORKING_DIRECTORY)
  cmake_parse_arguments(PP_GTEST "" "${one_value_args}" "" ${ARGN})

  # A capability folder (capabilities/<name>/) labels its tests: CI skips them when nothing they use changed.
  # Its test executables join pp_capability_<name>_tests too, for a standalone build that builds one capability's
  # tests (capabilities/).
  set(_pp_labels "")
  if(PP_CAPABILITY)
    set(_pp_labels PROPERTIES LABELS "capability:${PP_CAPABILITY}")
    pp_capability_add_test(${executable_target})
  endif()
  # Each test process gets a private TMPDIR; gtest_discover_tests prefixes
  # CROSSCOMPILING_EMULATOR to both discovery and every test command.
  if(NOT WIN32 AND NOT CMAKE_CROSSCOMPILING)
    set_property(TARGET ${executable_target} PROPERTY CROSSCOMPILING_EMULATOR
      "${PP_CORE_ROOT}/scripts/test/private_tmp.sh")
  endif()
  if(PP_GTEST_WORKING_DIRECTORY)
    gtest_discover_tests(
      ${executable_target}
      DISCOVERY_MODE PRE_TEST
      WORKING_DIRECTORY ${PP_GTEST_WORKING_DIRECTORY}
      ${_pp_labels})
  else()
    gtest_discover_tests(
      ${executable_target}
      DISCOVERY_MODE PRE_TEST
      ${_pp_labels})
  endif()
endfunction()
