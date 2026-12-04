# The card codec and the shared files, linking pp_core_people_card alone: code of it that calls into the rest of people
# fails to link here.
pp_core_add_lib_folder_tests(pp_core_people_card pp_core_people_card_test)
