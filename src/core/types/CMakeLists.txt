include(PpCoreCapability)
pp_core_capability(base)

add_library(pp_core_types STATIC
  Localized.cpp
  IPushDeviceRegistrar.cpp
  MeshConfig.cpp
  SchemaVersion.cpp
  ServiceEndpoints.cpp)
add_library(pp::core_types ALIAS pp_core_types)
target_include_directories(pp_core_types PUBLIC ${PP_BROWSER_CAPABILITY_SRC})
target_link_libraries(pp_core_types PUBLIC pp_common pp_crypto pp_mesh_types)
pp_core_apply_warnings(pp_core_types)

if(PP_BROWSER_BUILD_TESTS)
  pp_add_test_subdirectory(tests)
endif()
