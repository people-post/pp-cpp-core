# pp-cpp-core's pin list: the people-post libraries its capabilities build against, at one release tag each, for this
# repo's own CI (an app owns the version set, so an app that builds these capabilities pins the libraries itself and
# its tags win). -D<PREFIX>_GIT_TAG=… overrides one tag, -D<PREFIX>_SOURCE_DIR=… one library's source,
# -DPP_SIBLINGS_DIR=.. all of them.

include(PpFetchPin)

#      repo            tag               used by
pp_pin(pp-cpp-common      TAG v1.10.0)      # the runtime, JSON, logging, public addresses
pp_pin(pp-cpp-crypto      TAG v2.1.0)       # sodium, ML-KEM / ML-DSA, BoringSSL (namespace pp::crypto)
pp_pin(pp-cpp-mesh-types  TAG v2.5.0)       # the mesh's vocabulary (no sockets): rows, multiaddrs, hop records, limits
pp_pin(pp-cpp-third-party TAG v1.1.0)       # zlib (curl off it; diagnostics archives), googletest (tests): modules
pp_pin(pp-specs           TAG v1.3.0)       # tests (both): the shared contracts' frozen vectors (cmake/PpSpecs.cmake)
