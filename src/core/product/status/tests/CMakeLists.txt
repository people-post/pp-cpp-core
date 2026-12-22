include(PpCoreBase)
pp_core_add_base_folder_tests(pp_core_product_status pp_core_product_status_test LINK_LIBS pp_core_sockets)

# Fuzz target of the request handler anyone who reaches the port can call (CS027; docs/FUZZ.md).
pp_core_add_fuzz_target(status_http_request LINK pp_core_product_status)
