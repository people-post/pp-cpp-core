#pragma once

namespace pp::core {

// The build's version, from pp_core_product (PP_BUILD_RELEASE_VERSION / PP_BUILD_VERSION, from CMake's
// PP_RELEASE_VERSION / PP_VERSION). No
// fallback: a target that reads the version without linking it would ship a made-up one.
#if !defined(PP_BUILD_RELEASE_VERSION) || !defined(PP_BUILD_VERSION)
#error "AppVersion.h needs the build's version: link pp_core_product"
#endif

/** Full release string (may include -rc / -beta); used for About and User-Agent. */
inline constexpr const char* AppVersionString() {
  return PP_BUILD_RELEASE_VERSION;
}

/** Numeric project version without prerelease suffix (CMake `PP_VERSION`). */
inline constexpr const char* AppVersionCoreString() {
  return PP_BUILD_VERSION;
}

/**
 * Monotonic wire/capability generation for a future in-band messaging hello.
 * Bump only when intentionally cutting old peers. Not advertised via directory.
 */
inline constexpr int kProtocolGen = 1;

/** Minimum peer protocol_gen this build will accept once in-band hello exists. */
inline constexpr int kMinPeerProtocolGen = 1;

// Where an upgrade is offered is the app's: ProductIdentity::upgrade_url (core/base/ProductIdentity.h).

} // namespace pp::core
