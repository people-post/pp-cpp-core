# The codec's tests link the codec alone (and GoogleTest): a source of it that reaches into the rest of pp-cpp-core
# fails to link here.
add_executable(pp_core_payment_codec_test pay_codec_test.cpp)
target_link_libraries(pp_core_payment_codec_test PRIVATE GTest::gtest GTest::gtest_main pp_core_payment_codec)
pp_core_apply_warnings(pp_core_payment_codec_test)
pp_core_add_gtest(pp_core_payment_codec_test)
