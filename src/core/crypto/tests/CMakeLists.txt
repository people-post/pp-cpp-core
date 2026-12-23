# The crypto tests, and the signed-format vectors they read from pp-specs at its pinned tag
# (PP_SPECS_VECTORS_DIR, cmake/PpSpecs.cmake). pp-cpp-crypto v2.0.0 keeps no alg-id vector copy of its own.
pp_core_add_foundation_folder_tests(
  pp_core_crypto
  pp_core_crypto_test
  PRIVATE_DEFINITIONS
    PP_EXT_AREA_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/ext_area_vectors.json"
    PP_ALG_ID_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/alg_id_vectors.json"
    PP_KEM_BINDING_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/kem_binding_vectors.json"
    PP_LINK_HANDSHAKE_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/link_handshake_vectors.json"
    PP_RECOVERY_SEED_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/recovery_seed_vectors.json")

# Fuzz targets of the crypto decoders a stranger reaches (CS027; docs/FUZZ.md).
pp_core_add_fuzz_target(typed_blob LINK pp_core_crypto MAX_LEN 8192)
pp_core_add_fuzz_target(kem_binding LINK pp_core_crypto MAX_LEN 16384)
# What a contact sends (docs/FUZZ.md, the second group).
pp_core_add_fuzz_target(sealed_payload LINK pp_core_crypto)
pp_core_add_fuzz_target(link_reply LINK pp_core_crypto MAX_LEN 8192)
# Files and links the user opens or pastes (docs/FUZZ.md, the third group).
pp_core_add_fuzz_target(link_offer LINK pp_core_crypto MAX_LEN 8192)
pp_core_add_fuzz_target(recovery_phrase LINK pp_core_crypto)
