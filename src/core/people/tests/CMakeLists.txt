# data/account_locker_vectors.json: locker record v2's frozen vectors, read by the relay (SIGNED_FORMATS § 2.6);
# data/account_card_vectors.json: account card v5's and the key card's (§ 2.2), read by the relay too;
# relay_grant_vectors.json: relay grant v2's (§ 2.4), read by every relay that checks a send's grant;
# card_vectors.json: the card's (pp-specs contracts/sharing/CARD.md), its committed-file check skipped until the pinned
# pp-specs tag has it.
pp_core_add_lib_folder_tests(
  pp_core_people
  pp_core_people_test
  PRIVATE_DEFINITIONS
    PP_CARD_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/card_vectors.json"
    PP_ACCOUNT_LOCKER_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/account_locker_vectors.json"
    PP_ACCOUNT_CARD_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/account_card_vectors.json"
    PP_RELAY_GRANT_VECTORS_PATH="${PP_SPECS_VECTORS_DIR}/relay_grant_vectors.json")

# retired_keychain_backup_test reads the build's version (at-rest A011 reminder).
target_link_libraries(pp_core_people_test PRIVATE pp_core_runtime)
target_link_libraries(pp_core_people_test PRIVATE pp_core_people_testing)
