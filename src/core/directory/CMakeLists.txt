include(PpCoreCapability)
pp_core_capability(people)

# The people directory's words, their JSON and its two calls (pp-specs programs/dependency-graph DG008): below the
# people code and the directory's client, which both link it. It names no other core module and no pp-cpp-mesh-types:
# its words are core's own. pp-cpp-crypto reads a row's keys for shape.
add_library(pp_core_directory STATIC
  DirectoryCodecs.cpp
  DirectoryWords.cpp)
add_library(pp::core_directory ALIAS pp_core_directory)
target_include_directories(pp_core_directory PUBLIC ${PP_CAPABILITY_SRC})
target_link_libraries(pp_core_directory PUBLIC pp_common pp_crypto)
pp_core_apply_warnings(pp_core_directory)

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
