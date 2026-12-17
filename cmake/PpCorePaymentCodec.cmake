# The payment codecs alone (pp-specs contracts/relay/PAYMENT.md): pp_core_payment_codec, the `pp-pay/1:` reference and
# the `pp-pay-v1:` payment request a wallet reads, on the consumer's pp-cpp-common alone (target pp_common). Nothing
# else of pp-cpp-core, no pp-cpp-crypto: for a wallet that pays a relay's quote.
#
#   list(APPEND CMAKE_MODULE_PATH "<pp-cpp-core>/cmake")
#   include(PpCorePaymentCodec)    # after pp_common exists
#   target_link_libraries(<target> PRIVATE pp_core_payment_codec)
#
# PP_CORE_PAYMENT_CODEC_BUILD_TESTS (default OFF) also builds its tests, with this repository's GoogleTest.
# cmake/consumers/payment-codec is such a consumer, built by CI.
include_guard(GLOBAL)

if(NOT TARGET pp_common)
  message(FATAL_ERROR "PpCorePaymentCodec: target pp_common is missing (add pp-cpp-common first)")
endif()

include(PpCoreCapability) # PP_CORE_ROOT
include(PpCoreWarnings)
include(PpCoreTesting)

# In a function, so what it sets (PP_BUILD_TESTS) reaches only the folder it adds.
function(_pp_core_payment_codec_add)
  set(PP_BUILD_TESTS OFF)
  if(PP_CORE_PAYMENT_CODEC_BUILD_TESTS)
    set(PP_BUILD_TESTS ON)
    set(PP_CORE_BUILD_TESTS ON)
    enable_testing()
    pp_core_enable_googletest()
  endif()
  add_subdirectory("${PP_CORE_ROOT}/src/core/payment/codec" "${CMAKE_BINARY_DIR}/pp-core-payment-codec"
                   EXCLUDE_FROM_ALL)
endfunction()
_pp_core_payment_codec_add()

if(NOT TARGET pp_core_payment_codec)
  message(FATAL_ERROR "PpCorePaymentCodec: pp-cpp-core did not define pp_core_payment_codec")
endif()
