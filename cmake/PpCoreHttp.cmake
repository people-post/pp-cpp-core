# HTTP alone (pp-specs cpp-source-layout CS020): pp_core_http (pp::http), pp's fork of cpp-httplib 0.32
# (third_party/cpp-httplib/README.md): HTTP/1.1 server and client and WebSockets, with nothing else of pp-cpp-core.
# For a build that wants HTTP without the rest of core; pp-cpp-core's own build adds it too.
#
#   pp_pin_make_available(pp-cpp-core FILES_ONLY)   # or any checkout of it
#   pp_pin_source_dir(pp-cpp-core _core)
#   list(APPEND CMAKE_MODULE_PATH "${_core}/cmake")
#   include(PpCoreHttp)
#   target_link_libraries(<target> PRIVATE pp::http)
#
# Plain HTTP unless the consumer sets, before the include: PP_CORE_HTTP_TLS ON (needs pp-cpp-crypto's BoringSSL
# targets ssl and crypto) or PP_CORE_HTTP_ZLIB ON (needs ZLIB::ZLIB). Both are public definitions on pp_core_http: one
# setting for the whole build. cmake/consumers/http is such a consumer, and cmake/consumers/http-tls one with TLS,
# both built and run by CI.
include_guard(GLOBAL)

if(NOT TARGET pp_core_http)
  add_subdirectory("${CMAKE_CURRENT_LIST_DIR}/../third_party/cpp-httplib" "${CMAKE_CURRENT_BINARY_DIR}/pp-core-http"
                   EXCLUDE_FROM_ALL)
endif()
