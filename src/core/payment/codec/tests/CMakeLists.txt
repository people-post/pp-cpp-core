# The codec's tests link the codec alone (and GoogleTest): a source of it that reaches into the rest of pp-cpp-core
# fails to link here.
add_executable(pp_core_payment_codec_test pay_codec_test.cpp)
target_link_libraries(pp_core_payment_codec_test PRIVATE GTest::gtest GTest::gtest_main pp_core_payment_codec)
pp_core_apply_warnings(pp_core_payment_codec_test)
pp_core_add_gtest(pp_core_payment_codec_test)

# Payment text a wallet scans or the user pastes (CS027; docs/FUZZ.md, the third group).
pp_core_add_fuzz_target(pay_text LINK pp_core_payment_codec)
