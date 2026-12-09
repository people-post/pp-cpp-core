include(PpCoreCapability)
pp_core_capability(base)

add_library(pp_core_types STATIC
  Localized.cpp
  IPushDeviceRegistrar.cpp
  SchemaVersion.cpp
  ServiceEndpoints.cpp)
add_library(pp::core_types ALIAS pp_core_types)
target_include_directories(pp_core_types PUBLIC ${PP_CAPABILITY_SRC})
target_link_libraries(pp_core_types PUBLIC pp_common pp_crypto)
# The mesh's types (MeshConfig.h, DialWorthyMultiaddrs.h): left out only for the card alone (cmake/PpCoreCard.cmake),
# whose closure names no mesh type; every other build has pp-cpp-mesh-types and links it here.
if(NOT PP_CORE_CARD_ALONE)
  target_sources(pp_core_types PRIVATE MeshConfig.cpp)
  target_link_libraries(pp_core_types PUBLIC pp_mesh_types)
endif()
pp_core_apply_warnings(pp_core_types)

if(PP_BUILD_TESTS)
  pp_add_test_subdirectory(tests)
endif()
