# Identity (pp-specs programs/dependency-graph DG008, § 2.2): the account, its keys, its card and the card's entries,
# the device's id, and checking them. The files stay in people/ (no consumer changes an include); this one library
# holds them, on the card and the floor below: pp-cpp-common, pp-cpp-crypto, core's crypto, error, base and types.
# No mesh, curl or OpenSSL: cmake/PpCoreIdentity.cmake builds it alone, and scripts/check/check_module_deps.py refuses
# a mesh include or name in its files. people/CMakeLists.txt includes this file; so does PpCoreIdentity.cmake.
include_guard(GLOBAL)
include(PpCoreBase)
include(PpLinkClosure)

set(_pp_identity_dir "${CMAKE_CURRENT_LIST_DIR}")
pp_core_add_lib_library(pp_core_identity
  SOURCES
    ${_pp_identity_dir}/IdentityStore.cpp
    ${_pp_identity_dir}/AccountCard.cpp
    ${_pp_identity_dir}/CardKeys.cpp
    ${_pp_identity_dir}/types/KeyCard.cpp
    ${_pp_identity_dir}/CardMessaging.cpp
    ${_pp_identity_dir}/OwnedRelays.cpp
    ${_pp_identity_dir}/DeviceFeatures.cpp
    ${_pp_identity_dir}/DevicePeerId.cpp
    ${_pp_identity_dir}/PeerCards.cpp
    ${_pp_identity_dir}/PeerKemKeyStore.cpp
    ${_pp_identity_dir}/PeerSigningKeyStore.cpp
  PUBLIC_LIBS
    pp_core_people_card
    pp_core_types
    pp_core_error
    pp_core_crypto
    pp_crypto
    sodium)
pp_assert_network_free(pp_core_identity REASON "identity is built on its floor alone (DG008)")
