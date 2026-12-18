include(PpCoreCapability)
include(PpCoreBase)
pp_core_capability(base)

pp_core_add_foundation_library(pp_core_crypto
  SOURCES
    AttachmentContentHash.cpp
    BiometricUnlock.cpp
    DataKeyVault.cpp
    EncryptedPayload.cpp
    FileCipher.cpp
    GraceUnlock.cpp
    HybridKem.cpp
    IdentitySeedDeriver.cpp
    RecoveryPhrase.cpp
    RecoverySeed.cpp
    SealedDek.cpp
    Sha256Hex.cpp
    KemKeyBinding.cpp
    MlDsa.cpp
    MessageCipher.cpp
    PinKeyDeriver.cpp
    PeerIdForm.cpp
    RelayId.cpp
    PinResolver.cpp
    ProfileSecretsEngine.cpp
    ProfileUnlockGate.cpp
    LinkHandshake.cpp
    SignedBytes.cpp
    SignedReceive.cpp
    TypedBlob.cpp
  PUBLIC_LIBS
    pp_core_error
    pp_crypto
    sodium)

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()

# The blob id, on pp-cpp-common and pp-cpp-crypto alone (blob/: its own folder and target).
add_subdirectory(blob)

# Local dev builds only: bake a profile PIN in so the unlock prompt is skipped on every launch
# (also for iOS home-screen launches, which carry no environment). Never set in CI/release.
set(PP_DEV_PIN "" CACHE STRING "Dev only: profile PIN compiled into PinResolver fallback")
if(PP_DEV_PIN)
  target_compile_definitions(pp_core_crypto PRIVATE "PP_DEV_PIN=\"${PP_DEV_PIN}\"")
endif()
