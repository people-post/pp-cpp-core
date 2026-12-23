# data/account_locker_vectors.json: locker record v2's frozen vectors, read by the relay;
# data/account_card_vectors.json: account card v5's and the key card's, read by the relay too;
# relay_grant_vectors.json: relay grant v2's, read by every relay that checks a send's grant;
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

# retired_keychain_backup_test reads the build's version (the reminder to remove the cleanup).
target_link_libraries(pp_core_people_test PRIVATE pp_core_runtime)
target_link_libraries(pp_core_people_test PRIVATE pp_core_people_testing)

# Fuzz targets of the people readers anyone can send to (CS027; docs/FUZZ.md). A card with its keys and signatures is
# about 15 KB.
pp_core_add_fuzz_target(account_card LINK pp_core_people MAX_LEN 32768)
pp_core_add_fuzz_target(account_card_messages LINK pp_core_people MAX_LEN 32768)
pp_core_add_fuzz_target(relay_grant LINK pp_core_people MAX_LEN 16384)
# What a contact or a server we sign in to sends (docs/FUZZ.md, the second group).
pp_core_add_fuzz_target(account_locker_record LINK pp_core_people MAX_LEN 16384)
pp_core_add_fuzz_target(card_ext LINK pp_core_people)
# Files and links the user opens or pastes (docs/FUZZ.md, the third group). A card file with every entry type is about
# 35 KB: MAX_LEN stays above the largest seed, or libFuzzer cuts it short without a word.
pp_core_add_fuzz_target(card_file LINK pp_core_people MAX_LEN 40960)
