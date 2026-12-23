# The card codec and the shared files, linking pp_core_people_card alone: code of it that calls into the rest of people
# fails to link here.
pp_core_add_lib_folder_tests(pp_core_people_card pp_core_people_card_test)

# Files the user opens (CS027; docs/FUZZ.md, the third group). Its seeds include the card files (up to about 35 KB):
# MAX_LEN stays above the largest seed, or libFuzzer cuts it short without a word.
pp_core_add_fuzz_target(shared_file LINK pp_core_people_card MAX_LEN 40960)
