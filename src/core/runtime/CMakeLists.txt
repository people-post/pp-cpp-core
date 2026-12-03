include(PpCoreCapability)
include(PpCoreBase)
pp_core_capability(base)

# Headless-safe runtime: pp-cpp-common's AppRuntime (worker pool, coordinator, UI mailbox, owner
# threads; common/runtime/) with the product's owners registered, the executors every mesh takes
# (AppRuntimeMeshExecutors), and the product version (pp-node, tests).
pp_core_add_foundation_library(pp_core_runtime
  SOURCES
    AppRuntimeMeshExecutors.cpp
  PUBLIC_LIBS
    pp_common
    pp_mesh_types
)

# Time to finish a transfer in the background (BackgroundActivity): iOS asks UIKit; elsewhere nothing to ask.
# Here (base) rather than foundation/platform: capabilities hold one and may not include the product's platform.
if(PP_BROWSER_IS_IOS)
  target_sources(pp_core_runtime PRIVATE BackgroundActivity_Ios.mm)
  target_link_libraries(pp_core_runtime PUBLIC "-framework UIKit")
else()
  target_sources(pp_core_runtime PRIVATE BackgroundActivity_Default.cpp)
endif()

if(PP_BROWSER_BUILD_TESTS)
  pp_add_test_subdirectory(tests)
endif()

if(PP_BROWSER_HEADLESS)
  return()
endif()

# GUI process runtime: lifecycle + background sync cadence (mailbox is in runtime_core).
pp_core_add_foundation_library(pp_core_runtime_app
  SOURCES
    AppLifecycle.cpp
    BackgroundSyncScheduler.cpp
  PUBLIC_LIBS
    pp_core_runtime)

