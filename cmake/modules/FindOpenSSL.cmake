# curl's find_package(OpenSSL), only inside curl's folder (cmake/PpCoreDependencies.cmake puts this directory on the
# module path there): pp-cpp-crypto's BoringSSL, by its own targets ssl and crypto. No OpenSSL:: name is defined, so a
# consumer's own OpenSSL keeps those names (pp-specs cpp-source-layout CS015).
if(NOT TARGET ssl OR NOT TARGET crypto OR NOT PP_CRYPTO_BORINGSSL_INCLUDE_DIR)
  message(FATAL_ERROR "pp-cpp-core: curl needs pp-cpp-crypto's BoringSSL (targets ssl, crypto); add pp-cpp-crypto first")
endif()
set(OpenSSL_FOUND TRUE)
set(OPENSSL_FOUND TRUE)
set(OPENSSL_INCLUDE_DIR "${PP_CRYPTO_BORINGSSL_INCLUDE_DIR}")
set(OPENSSL_SSL_LIBRARY ssl)
set(OPENSSL_CRYPTO_LIBRARY crypto)
set(OPENSSL_LIBRARIES ssl crypto)
if(NOT OpenSSL_FIND_QUIETLY)
  message(STATUS "Found OpenSSL (pp-cpp-crypto's BoringSSL): ${OPENSSL_INCLUDE_DIR}")
endif()
