include(PpCoreCapability)
include(PpCoreBase)
pp_core_capability(people)

add_library(pp_core_people_types STATIC
  types/PeopleDiscoveryBlocks.cpp)
add_library(pp::core_people_types ALIAS pp_core_people_types)
target_include_directories(pp_core_people_types PUBLIC ${PP_CAPABILITY_SRC})
target_link_libraries(pp_core_people_types PUBLIC pp_core_base pp_core_directory)
pp_core_apply_warnings(pp_core_people_types)

# The card and the shared files, network-free (card/: its own folder and target).
add_subdirectory(card)
# Identity: the account, its keys, its card and its entries, the device's id, and checking them (pp_core_identity).
include(${CMAKE_CURRENT_SOURCE_DIR}/Identity.cmake)

set(PP_DOMAIN_PEOPLE_SOURCES
  AvatarGlyph.cpp
  ProfileIconCache.cpp
  AccountStateCodec.cpp
  ContactJson.cpp
  ContactIdentity.cpp
  DirectoryAnswers.cpp
  DirectoryHitRank.cpp
  ContactReachability.cpp
  ContactsStore.cpp
  ContactAddressDisclosure.cpp
  LinkDeviceCoordinator.cpp
  LinkDeviceExchange.cpp
  LinkOffer.cpp
  AccountLocker.cpp
  ContactClock.cpp
  RetiredKeychainBackup.cpp
  MeshHopPolicy.cpp
  MeshNodeReputation.cpp
  LastGoodRelayStore.cpp
  RelayGrantSigner.cpp
  RelaySetRules.cpp
  AmpRelays.cpp
  PeerAccountBook.cpp
  PeopleLookupFailure.cpp
  PeerDisplayLabel.cpp
  RegistrationStatus.cpp
  AccountCardRequest.cpp
)

pp_core_add_lib_library(pp_core_people
  SOURCES ${PP_DOMAIN_PEOPLE_SOURCES}
  PUBLIC_LIBS
    pp_core_people_types
    pp_core_identity
    pp_core_people_card
    pp_core_error
    pp_core_crypto
    pp_crypto
    sodium)

if(PP_BUILD_TESTS)
  # People's stores in memory (peer cards): test binaries only, never linked into a product.
  pp_core_add_lib_library(pp_core_people_testing
    SOURCES
      testing/InMemoryPeerCards.cpp
    PUBLIC_LIBS
      pp_core_people)
  pp_core_add_own_test_subdirectory(tests)
endif()

if(NOT PP_HEADLESS)
  include(PpCoreDomain)
  pp_core_add_domain_library(pp_core_people_peers
    SOURCES
      DirectoryShadowCache.cpp
      AccountCardPolicy.cpp
      OwnCards.cpp
    PUBLIC_LIBS
      pp_core_people
      pp_mesh_types
      pp_core_runtime
      # AccountKeyResolver.h forwards to the client's resolver (net/) until core's next major (DG008). Linked only
      # where this build has net, so the people capability still configures alone.
      $<TARGET_NAME_IF_EXISTS:pp_core_net>)
  if(PP_BUILD_TESTS)
    pp_core_add_own_test_subdirectory(peers/tests)
  endif()
endif()
