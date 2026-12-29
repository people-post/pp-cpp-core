#pragma once

/**
 * GCC 12 at -O2 and up gives false warnings from inside the standard library's inlined code that GCC 13 does not:
 * -Wrestrict on a string literal + std::string, and -Wstringop-overflow or -Warray-bounds on a vector insert after a
 * push_back. Each is silenced at its one site, for GCC 12 alone, with the reason named there:
 *
 *   // GCC 12: a string literal + std::string (GCC 13 does not warn)
 *   PP_CORE_GCC12_FALSE_WARNING_BEGIN("-Wrestrict")
 *   out += ":" + std::to_string(port);
 *   PP_CORE_GCC12_FALSE_WARNING_END
 *
 * A warning another compiler gives too is a real one: fix the code instead.
 */

#if defined(__GNUC__) && !defined(__clang__) && __GNUC__ == 12
#define PP_CORE_GCC12_PRAGMA(text) _Pragma(#text)
#define PP_CORE_GCC12_FALSE_WARNING_BEGIN(warning) \
  _Pragma("GCC diagnostic push") PP_CORE_GCC12_PRAGMA(GCC diagnostic ignored warning)
#define PP_CORE_GCC12_FALSE_WARNING_END _Pragma("GCC diagnostic pop")
#else
#define PP_CORE_GCC12_FALSE_WARNING_BEGIN(warning)
#define PP_CORE_GCC12_FALSE_WARNING_END
#endif
