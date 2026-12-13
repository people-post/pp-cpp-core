include(PpCoreCapability)
pp_core_capability(base)

add_library(pp_core_base STATIC
  ImageMetadata.cpp
  BoundedRead.cpp
  LengthPrefixedCodec.cpp
  DeviceName.cpp
  Iso8601.cpp
  ProductIdentity.cpp
  RenamedEnv.cpp
  ShareableLine.cpp)
add_library(pp::core_base ALIAS pp_core_base)
target_include_directories(pp_core_base PUBLIC ${PP_CAPABILITY_SRC})
target_link_libraries(pp_core_base PUBLIC pp_core_types pp_crypto)
pp_core_apply_warnings(pp_core_base)

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
