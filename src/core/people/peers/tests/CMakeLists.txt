include(PpCoreTesting)

file(GLOB _peers_tests CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/*_test.cpp")
add_executable(pp_core_domain_peers_test ${_peers_tests})
target_link_libraries(pp_core_domain_peers_test PRIVATE
  pp_core_people_peers
  pp_core_people_testing
  GTest::gtest
  GTest::gtest_main)
pp_core_apply_warnings(pp_core_domain_peers_test)
pp_core_add_gtest(pp_core_domain_peers_test)
