# pp-cpp-core's pin list: the people-post libraries its capabilities build against, at one release tag each, for this
# repo's own CI (pp-browser projects/capability-repos CR012; DESIGN rule 4: an app owns the version set, so an app that
# builds these capabilities pins the libraries itself and its tags win). -D<PREFIX>_GIT_TAG=… overrides one tag,
# -D<PREFIX>_SOURCE_DIR=… one library's source, -DPP_SIBLINGS_DIR=.. all of them.

include(PpFetchPin)

#      repo           tag                  used by
pp_pin(pp-cpp-common  TAG v1.5.2)          # the runtime, JSON, logging
pp_pin(pp-cpp-crypto  TAG v1.4.1)          # sodium, ML-KEM / ML-DSA, BoringSSL
pp_pin(pp-cpp-amp     TAG v6.1.0)          # the Amp links
pp_pin(pp-cpp-mesh    TAG v10.2.0)         # the mesh host and its services
pp_pin(pp-specs       TAG v1.1.0)          # tests (both): the shared contracts' frozen vectors (cmake/PpSpecs.cmake)
