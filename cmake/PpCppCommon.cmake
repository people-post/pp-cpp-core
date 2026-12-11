# Add people-post/pp-cpp-common (namespace pp) as target pp_common, at its pin (cmake/PpPins.cmake;
# PP_CPP_COMMON_GIT_TAG, a release tag on that repo's main line), a local checkout (PP_CPP_COMMON_SOURCE_DIR) or a
# sibling (PP_SIBLINGS_DIR).

if(TARGET pp_common)
  return()
endif()

# Its tests are its own: off inside this build since v1.10.0 (they default to its top level).
pp_pin_make_available(pp-cpp-common)

if(NOT TARGET pp_common)
  message(FATAL_ERROR "pp-cpp-common did not define target pp_common")
endif()
