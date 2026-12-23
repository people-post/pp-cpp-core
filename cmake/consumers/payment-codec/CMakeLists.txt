# A consumer of the payment codecs alone (cmake/PpCorePaymentCodec.cmake), as a wallet is: pp-cpp-common at this
# repository's pin, then the codec and its tests. CI (build.yml, the build job's "The payment codec alone" step) builds
# and runs it, and fails if pp-cpp-crypto, pp-cpp-mesh-types or curl was fetched.
#
#   cmake -S cmake/consumers/payment-codec -B build-payment-codec -G Ninja && cmake --build build-payment-codec
#   ctest --test-dir build-payment-codec
cmake_minimum_required(VERSION 3.24)
get_filename_component(_pp_core_root "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
list(APPEND CMAKE_MODULE_PATH "${_pp_core_root}/cmake")
include(CompilerCache)
pp_configure_compiler_cache()
project(pp-core-payment-codec-alone LANGUAGES CXX C)
pp_finalize_compiler_cache()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL" CACHE STRING "MSVC runtime library" FORCE)
  add_compile_definitions(NOMINMAX _WIN32_WINNT=0x0601)
  add_compile_options("$<$<COMPILE_LANGUAGE:C,CXX>:/utf-8>")
endif()

include(PpPins)
include(PpCppCommon)

enable_testing()
set(PP_CORE_PAYMENT_CODEC_BUILD_TESTS ON)
include(PpCorePaymentCodec)

# The codec's folder is added EXCLUDE_FROM_ALL, as in any consumer: build it, its tests and its fuzz target's seed
# replay by default here.
add_custom_target(payment_codec_alone ALL
  DEPENDS pp_core_payment_codec pp_core_payment_codec_test pp_core_fuzz_pay_text)
