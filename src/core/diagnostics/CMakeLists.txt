include(PpCoreCapability)
include(PpCoreBase)
pp_core_capability(base)

pp_core_add_foundation_library(pp_core_diagnostics
  SOURCES
    CrashBreadcrumbs.cpp
    CrashDump.cpp
    CrashReportEnvelope.cpp
    DiagnosticsSelfCheck.cpp
    LogFile.cpp
    RunLogBundle.cpp
  PUBLIC_LIBS
    pp_core_runtime)
# Peak resident memory for metrics (OsPeakRss): getrusage on POSIX, unknown elsewhere.
if(PP_BROWSER_DESKTOP_OS STREQUAL "WIN32")
  target_sources(pp_core_diagnostics PRIVATE OsPeakRss_Default.cpp)
else()
  target_sources(pp_core_diagnostics PRIVATE OsPeakRss_Posix.cpp)
endif()
# Current memory for metrics (OsCurrentMemory): task_info on Apple, /proc on Linux / Android, GetProcessMemoryInfo on
# Windows.
if(APPLE)
  target_sources(pp_core_diagnostics PRIVATE OsCurrentMemory_Darwin.cpp)
elseif(PP_BROWSER_DESKTOP_OS STREQUAL "WIN32")
  target_sources(pp_core_diagnostics PRIVATE OsCurrentMemory_Win32.cpp)
  target_link_libraries(pp_core_diagnostics PRIVATE psapi)
else()
  target_sources(pp_core_diagnostics PRIVATE OsCurrentMemory_Posix.cpp)
endif()
# gzip for "Send run logs" (RunLogBundle): the vendored zlib every build already has (cmake/PpCoreDependencies.cmake).
target_link_libraries(pp_core_diagnostics PRIVATE ZLIB::ZLIB)
# dladdr (CrashDump image_base) — libdl on older glibc.
target_link_libraries(pp_core_diagnostics PRIVATE ${CMAKE_DL_LIBS})

if(PP_BROWSER_BUILD_TESTS)
  pp_add_test_subdirectory(tests)
endif()
