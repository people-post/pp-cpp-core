# The blob id (pp-specs contracts/relay/STORE.md § The blob id): the id, its chunk proofs and their check, and the
# builder that hashes a blob fed in pieces. On pp-cpp-common and pp-cpp-crypto alone, checked here at configure: a
# store and a reader that checks a download link this target and nothing else of pp-cpp-core.
include(PpCoreWarnings)
include(PpLinkClosure)

add_library(pp_core_blob_id STATIC BlobId.cpp)
add_library(pp::core_blob_id ALIAS pp_core_blob_id)
pp_core_own_include_root(_pp_own_root)
target_include_directories(pp_core_blob_id PUBLIC ${_pp_own_root})
target_link_libraries(pp_core_blob_id PUBLIC pp_common pp_crypto)
pp_core_apply_warnings(pp_core_blob_id)
pp_assert_links_only(pp_core_blob_id ONLY pp_common pp_crypto REASON "a store and a download check link it alone")

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
