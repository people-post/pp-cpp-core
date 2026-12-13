# The card alone (pp-specs programs/cards SC010): pp_core_people_card and what it links (src/core types, base, error,
# crypto), on top of the consumer's pp-cpp-common and pp-cpp-crypto (targets pp_common, pp_crypto, sodium). No
# pp-cpp-mesh-types, curl or OpenSSL: for a build that has none of them, such as the ledger's client. A consumer with
# all of pp-cpp-core's dependencies (an app, a node, the operator app) adds its modules as usual instead.
#
#   list(APPEND CMAKE_MODULE_PATH "<pp-cpp-core>/cmake")
#   include(PpCoreCard)            # after pp_common, pp_crypto and sodium exist
#   target_link_libraries(<target> PRIVATE pp_core_people_card)
#
# PP_CORE_CARD_BUILD_TESTS (default OFF) also builds the card's own tests, with this repository's GoogleTest; the other
# modules' tests are never built here. cmake/consumers/card is such a consumer, built by CI.
include_guard(GLOBAL)

foreach(_pp_needed pp_common pp_crypto sodium)
  if(NOT TARGET ${_pp_needed})
    message(FATAL_ERROR "PpCoreCard: target ${_pp_needed} is missing (add pp-cpp-common and pp-cpp-crypto first)")
  endif()
endforeach()

include(PpCoreCapability) # PP_CORE_ROOT
include(PpCoreWarnings)
include(PpCoreBase)
include(PpCoreTesting)
include(PpLinkClosure)

# In a function, so what it sets (PP_CORE_CARD_ALONE, PP_BUILD_TESTS) reaches only the folders it adds.
function(_pp_core_card_add)
  set(PP_CORE_CARD_ALONE ON)
  set(PP_BUILD_TESTS OFF)
  foreach(_pp_mod types base error crypto)
    add_subdirectory("${PP_CORE_ROOT}/src/core/${_pp_mod}" "${CMAKE_BINARY_DIR}/pp-core-card/${_pp_mod}"
                     EXCLUDE_FROM_ALL)
  endforeach()
  if(PP_CORE_CARD_BUILD_TESTS)
    set(PP_BUILD_TESTS ON)
    set(PP_CORE_BUILD_TESTS ON) # card's own tests
    enable_testing()
    pp_core_enable_googletest()
  endif()
  add_subdirectory("${PP_CORE_ROOT}/src/core/people/card" "${CMAKE_BINARY_DIR}/pp-core-card/people/card"
                   EXCLUDE_FROM_ALL)
endfunction()
_pp_core_card_add()

if(NOT TARGET pp_core_people_card)
  message(FATAL_ERROR "PpCoreCard: pp-cpp-core did not define pp_core_people_card")
endif()
