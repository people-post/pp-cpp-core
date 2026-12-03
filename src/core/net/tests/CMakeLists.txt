# relay_sign_vectors.json (pp-specs, at its pinned tag): the mailbox builders rebuild its accepted calls' bytes.
pp_core_add_lib_folder_tests(
  pp_core_net
  pp_core_net_test
  PRIVATE_DEFINITIONS
    PP_RELAY_SIGN_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_sign_vectors.json"
  LINK_LIBS
    pp_core_net_testing
    CURL::libcurl
    pp_core_sockets
    pp_core_net_registration)
