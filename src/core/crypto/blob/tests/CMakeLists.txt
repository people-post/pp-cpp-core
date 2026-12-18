# The blob id's tests link the target alone (and GoogleTest): a source of it that reaches into the rest of pp-cpp-core
# fails to link here.
add_executable(pp_core_blob_id_test blob_id_test.cpp)
target_link_libraries(pp_core_blob_id_test PRIVATE GTest::gtest GTest::gtest_main pp_core_blob_id)
pp_core_apply_warnings(pp_core_blob_id_test)
pp_core_add_gtest(pp_core_blob_id_test)
