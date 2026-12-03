# pp-cpp-core's root (its third_party/ and scripts/), wherever the build found this file: this repo's own root build,
# or an app that pins pp-cpp-core and puts its cmake/ on the module path. Never the app's root: that is PP_APP_ROOT.
get_filename_component(PP_CORE_ROOT "${CMAKE_CURRENT_LIST_DIR}/.." ABSOLUTE)

# A module under src/core/<module>/ (CS005: headers beside sources, included as "core/<module>/…").
# pp_core_capability(<name>) labels that module's tests capability:<name>. The include root is this repo's src/.
macro(pp_core_capability name)
  set(PP_BROWSER_CAPABILITY ${name})
  set(PP_BROWSER_CAPABILITY_SRC "${PP_CORE_ROOT}/src")
endmacro()

# Every core target includes "core/…" from this repo's src/. An app's own sources stay on PP_APP_ROOT/src.
macro(pp_core_own_include_root out)
  set(${out} "${PP_CORE_ROOT}/src")
endmacro()
