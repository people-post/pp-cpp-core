# relay_sign_vectors.json (pp-specs, at its pinned tag): the mailbox builders rebuild its accepted calls' bytes.
# relay_link_vectors.json: the link's and the claim code's texts, and the claim's signed bytes.
# node_relay_vectors.json: invites, revokes, offers and paying a relay (written here; its committed-file check skips
# until the pinned tag has it).
pp_core_add_lib_folder_tests(
  pp_core_net
  pp_core_net_test
  PRIVATE_DEFINITIONS
    PP_RELAY_SIGN_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_sign_vectors.json"
    PP_RELAY_LINK_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_link_vectors.json"
    PP_NODE_RELAY_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/node_relay_vectors.json"
  LINK_LIBS
    pp_core_net_testing
    CURL::libcurl
    pp_core_sockets
    pp_core_net_registration
    ${CMAKE_DL_LIBS})

# Fuzz targets of the answers and links the app reads from outside (CS027; docs/FUZZ.md). An identity answer carries a
# certificate, about 39 KB with a set change. MAX_LEN stays above the largest seed, or libFuzzer cuts it short without a
# word.
pp_core_add_fuzz_target(relay_identity LINK pp_core_net MAX_LEN 49152)
pp_core_add_fuzz_target(relay_link LINK pp_core_net)
pp_core_add_fuzz_target(backend_answers LINK pp_core_net MAX_LEN 16384)
# The answers of a relay the app chose (docs/FUZZ.md, the second group); an offers answer reaches about 41 KB.
pp_core_add_fuzz_target(relay_answers LINK pp_core_net MAX_LEN 49152)
