include(PpCoreCapability)
pp_core_capability(node)

include(PpCoreDomain)

# Node-role mesh services: what a node hosts, its DHT / directory config and self row. Headless —
# the product's mesh (feature/product ProductMesh) and pp-node share it.
pp_core_add_domain_library(pp_core_node
  SOURCES
    NodeMeshServices.cpp
  PUBLIC_LIBS
    pp_mesh
    pp_core_people
    pp_core_runtime)

if(PP_BROWSER_BUILD_TESTS)
  pp_add_test_subdirectory(tests)
endif()
