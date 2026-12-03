include(PpCoreTesting)

add_executable(pp_core_domain_node_test node_mesh_services_test.cpp)
target_link_libraries(pp_core_domain_node_test PRIVATE
  pp_core_node
  GTest::gtest
  GTest::gtest_main)
pp_core_apply_warnings(pp_core_domain_node_test)
pp_core_add_gtest(pp_core_domain_node_test)
