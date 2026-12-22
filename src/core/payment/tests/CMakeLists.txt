pp_core_add_lib_folder_tests(
  pp_core_payment
  pp_core_payment_test
  LINK_LIBS
    pp_core_people)

# Fuzz target of the promise a contact sends (CS027; docs/FUZZ.md).
pp_core_add_fuzz_target(payment_promise LINK pp_core_payment MAX_LEN 16384)
