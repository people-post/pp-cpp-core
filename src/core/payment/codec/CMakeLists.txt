# The payment's text codecs (pp-specs contracts/relay/PAYMENT.md): the `pp-pay/1:` reference and the `pp-pay-v1:`
# payment request a wallet reads. On pp-cpp-common alone, checked here at configure: a wallet links this target and
# nothing else of pp-cpp-core (cmake/PpCorePaymentCodec.cmake; cmake/consumers/payment-codec builds it so in CI). Its
# base64url is its own (internal/), as pp-cpp-crypto's is not in that closure.
include(PpCoreCapability)
include(PpCoreWarnings)
include(PpLinkClosure)
pp_core_capability(payment)

add_library(pp_core_payment_codec STATIC
  PayReference.cpp
  PayRequest.cpp
  internal/Base64Url.cpp)
add_library(pp::core_payment_codec ALIAS pp_core_payment_codec)
pp_core_own_include_root(_pp_own_root)
target_include_directories(pp_core_payment_codec PUBLIC ${_pp_own_root})
target_link_libraries(pp_core_payment_codec PUBLIC pp_common)
pp_core_apply_warnings(pp_core_payment_codec)
pp_assert_links_only(pp_core_payment_codec ONLY pp_common REASON "a wallet links it alone")

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
