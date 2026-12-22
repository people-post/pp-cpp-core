include(PpCoreBase)
pp_core_add_base_folder_tests(pp_core_base pp_core_base_test)

# Fuzz target of a picture's header a contact sends (CS027; docs/FUZZ.md).
pp_core_add_fuzz_target(image_header LINK pp_core_base MAX_LEN 65536)
