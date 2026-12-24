# Identity alone (pp-specs programs/dependency-graph DG008, § 2.2): pp_core_identity on its floor, which is the card
# (cmake/PpCoreCard.cmake: core's types, base, error and crypto) and nothing else. No pp-cpp-mesh-types, curl or
# OpenSSL. A consumer with all of pp-cpp-core's dependencies adds its modules as usual instead.
#
#   list(APPEND CMAKE_MODULE_PATH "<pp-cpp-core>/cmake")
#   include(PpCoreIdentity)        # after pp_common, pp_crypto and sodium exist
#   target_link_libraries(<target> PRIVATE pp_core_identity)
#
# cmake/consumers/identity is such a consumer, built by CI.
include_guard(GLOBAL)

include(PpCoreCard)

include("${PP_CORE_ROOT}/src/core/people/Identity.cmake")

if(NOT TARGET pp_core_identity)
  message(FATAL_ERROR "PpCoreIdentity: pp-cpp-core did not define pp_core_identity")
endif()
