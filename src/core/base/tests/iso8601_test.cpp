#include "core/base/Iso8601.h"

#include <gtest/gtest.h>

namespace pp::core {
namespace {

TEST(Iso8601Test, FormatsAsDateToIsoString) {
  EXPECT_EQ(FormatIso8601UnixMs(0), "1970-01-01T00:00:00.000Z");
  EXPECT_EQ(FormatIso8601UnixMs(1783944000123), "2026-07-13T12:00:00.123Z");
  EXPECT_EQ(FormatIso8601UnixMs(-1), "");
}

TEST(Iso8601Test, ParsesWithAndWithoutFraction) {
  EXPECT_EQ(ParseIso8601UnixMs("2026-07-13T12:00:00Z"), 1783944000000);
  EXPECT_EQ(ParseIso8601UnixMs("2026-07-13T12:00:00.123Z"), 1783944000123);
  EXPECT_EQ(ParseIso8601UnixMs("2026-07-13T12:00:00.5Z"), 1783944000500);
  EXPECT_EQ(ParseIso8601UnixMs("2026-07-13T12:00:00.123456Z"), 1783944000123);
}

TEST(Iso8601Test, RefusesMalformed) {
  EXPECT_FALSE(ParseIso8601UnixMs(""));
  EXPECT_FALSE(ParseIso8601UnixMs("2026-07-13"));
  EXPECT_FALSE(ParseIso8601UnixMs("not a time at all!!"));
}

TEST(Iso8601Test, RoundTrips) {
  for (const int64_t ms : {int64_t{0}, int64_t{999}, int64_t{1783944000123}, int64_t{4102444799999}}) {
    EXPECT_EQ(ParseIso8601UnixMs(FormatIso8601UnixMs(ms)), ms);
  }
}

} // namespace
} // namespace pp::core
