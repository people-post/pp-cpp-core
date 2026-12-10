#pragma once

namespace pp::core {

/**
 * True only in developer builds. A build is a developer build when it defines PP_DEV_TOOLS, or bakes a PIN in
 * (PP_DEV_PIN): the same builds that skip the unlock prompt. The app's build defines them, on every platform it builds
 * for. Release / TestFlight / store builds define neither, so they never show developer-only pages.
 */
#if defined(PP_DEV_TOOLS) || defined(PP_DEV_PIN)
inline constexpr bool kDevToolsBuild = true;
#else
inline constexpr bool kDevToolsBuild = false;
#endif

/**
 * True only in the UI demo app (PP_UI_DEMO, which the app's build defines for it): a separate developer-only app with
 * fixed fake data and no backend address. Every demo decision lives in an always-compiled function that takes a bool
 * (here ResolveBackendOrigin, UploadAllowed; the app has its own); this constant only decides what the call sites pass,
 * so the normal build's tests cover the demo behaviour.
 */
#if defined(PP_UI_DEMO)
inline constexpr bool kUiDemoBuild = true;
#else
inline constexpr bool kUiDemoBuild = false;
#endif

/**
 * A relay a person types (My relays) or a QR code names may be a plain `http://` one or at a local address (this
 * device, a private network): developer builds and debug builds only (the lab's plain relays); never on the card.
 * Release builds take neither.
 */
#ifdef NDEBUG
inline constexpr bool kDeveloperRelaysAllowed = kDevToolsBuild;
#else
inline constexpr bool kDeveloperRelaysAllowed = true;
#endif

} // namespace pp::core
