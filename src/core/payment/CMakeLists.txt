include(PpCoreCapability)
include(PpCoreBase)
pp_core_capability(payment)

# Payment promises: the signed promise, its codec and checks, the store and the lifecycle that
# every paid service uses, and the unit amounts are in (PaymentTypes). Over people (the signer, the counterparty's
# trust); what a service charges and how a promise travels stay with the service.
pp_core_add_lib_library(pp_core_payment
  SOURCES
    PaymentPromiseAvoid.cpp
    PaymentPromiseCodec.cpp
    PaymentPromiseInbound.cpp
    PaymentPromiseLifecycle.cpp
    PaymentPromiseStore.cpp
  PUBLIC_LIBS
    pp_core_people_types
    pp_core_error
    pp_core_crypto)

# The reference and payment request codecs, on pp-cpp-common alone (a wallet's target).
add_subdirectory(codec)

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
