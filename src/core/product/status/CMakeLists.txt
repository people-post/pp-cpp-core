# A host's status server (StatusHttpServer: /healthz, /status, /metrics and the host's routes) and its process and build
# metrics (ProcessMetrics), for a service process an operator runs. The apps do not link it. It serves on pp::http
# (cmake/PpCoreHttp.cmake): plain HTTP unless the build set PP_CORE_HTTP_TLS before pp::http was first included.
include(PpCoreCapability)
include(PpCoreBase)
# pp::http needs Windows 10 (_WIN32_WINNT 0x0A00 and up). A root that names an older Windows for its build (this
# repository's own names Windows 7) gets 0x0A00 in this folder alone: the server's sources, its tests, and pp::http when
# this folder includes it first.
if(WIN32)
  get_directory_property(_pp_status_defs COMPILE_DEFINITIONS)
  foreach(_pp_def IN LISTS _pp_status_defs)
    if(_pp_def MATCHES "^_WIN32_WINNT=(0x[0-9A-Fa-f]+)$")
      math(EXPR _pp_winnt "${CMAKE_MATCH_1}")
      if(_pp_winnt LESS 2560) # 0x0A00
        list(REMOVE_ITEM _pp_status_defs "${_pp_def}")
        list(APPEND _pp_status_defs _WIN32_WINNT=0x0A00)
        set_directory_properties(PROPERTIES COMPILE_DEFINITIONS "${_pp_status_defs}")
      endif()
      break()
    endif()
  endforeach()
endif()
include(PpCoreHttp)
pp_core_capability(product)

pp_core_add_foundation_library(pp_core_product_status
  SOURCES
    ProcessMetrics.cpp
    StatusHttpProtocol.cpp
    StatusHttpServer.cpp
  PUBLIC_LIBS
    pp_core_platform
  PRIVATE_LIBS
    pp::http)
# Built when something links it (a host, the tests below): an app's build compiles none of it.
set_target_properties(pp_core_product_status PROPERTIES EXCLUDE_FROM_ALL ON)

if(PP_BUILD_TESTS)
  pp_core_add_own_test_subdirectory(tests)
endif()
