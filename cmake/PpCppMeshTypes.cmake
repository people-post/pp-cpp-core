# Add people-post/pp-cpp-mesh-types (namespace pp::mesh, includes mesh/types/…) as target pp_mesh_types: the mesh's
# vocabulary — directory rows, multiaddrs, hop and relay records, the mesh's configuration — with no sockets. Core
# needs nothing else of the mesh (pp-browser projects/capability-repos CR031 step 5). At its pin
# (cmake/PpPins.cmake; PP_CPP_MESH_TYPES_GIT_TAG, a release tag on that repo's main line), a local checkout
# (PP_CPP_MESH_TYPES_SOURCE_DIR) or a sibling (PP_SIBLINGS_DIR). Include after pp-cpp-common: it takes pp_common from
# here. An app that also builds pp-cpp-mesh (v11.1 or later) gets the types from whichever defines them first.

if(TARGET pp_mesh_types)
  return()
endif()

set(PP_MESH_TYPES_BUILD_TESTS OFF CACHE BOOL "Build pp-cpp-mesh-types tests" FORCE)
set(PP_MESH_TYPES_WARNINGS_AS_ERRORS ${PP_WARNINGS_AS_ERRORS})

pp_pin_make_available(pp-cpp-mesh-types)

if(NOT TARGET pp_mesh_types)
  message(FATAL_ERROR "pp-cpp-mesh-types did not define target pp_mesh_types")
endif()
