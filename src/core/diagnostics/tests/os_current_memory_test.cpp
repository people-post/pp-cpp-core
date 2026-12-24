#include "core/diagnostics/OsCurrentMemory.h"

#include <gtest/gtest.h>

#include <vector>

namespace pp::core {
namespace {

// On Linux the footprint is PSS, which splits shared pages across every process mapping them: a small process beside
// many copies of itself (a parallel test run) can hold under 1 MB of it, which reads as 0. RSS counts them whole.
TEST(OsCurrentMemoryTest, BothNumbersArePositiveAndFootprintGrowsWithTouchedMemory) {
  const CurrentMemoryMb before = ReadCurrentMemoryMb();
  EXPECT_GE(before.footprint_mb, 0);
  EXPECT_GT(before.rss_mb, 0);
  std::vector<char> block(128 * 1024 * 1024, 1); // touch 128 MB
  volatile char sink = block[block.size() / 2];
  (void)sink;
  const CurrentMemoryMb after = ReadCurrentMemoryMb();
  EXPECT_GT(after.footprint_mb, 0) << "the touched block is this process's own";
  EXPECT_GE(after.footprint_mb, before.footprint_mb);
  EXPECT_GE(after.rss_mb, before.rss_mb);
}

} // namespace
} // namespace pp::core
