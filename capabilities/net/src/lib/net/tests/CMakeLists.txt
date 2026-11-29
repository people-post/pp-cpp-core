# relay_sign_vectors.json (pp-specs, at its pinned tag): the mailbox builders rebuild its accepted calls' bytes.
pp_browser_add_lib_folder_tests(
  pp_lib_net
  pp_browser_net_test
  PRIVATE_DEFINITIONS
    PP_RELAY_SIGN_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_sign_vectors.json"
  LINK_LIBS
    pp_lib_net_testing
    CURL::libcurl
    pp_foundation_sockets)
