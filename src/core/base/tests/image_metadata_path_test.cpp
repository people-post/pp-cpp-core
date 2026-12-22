// The image reads take their path as UTF-8. `std::filesystem::path(std::string)` and the narrow file calls read it as
// the ANSI code page on Windows, so a picture under a Chinese name was "unreadable" there. These tests read one under
// such a name: on Windows they fail if a read goes the narrow way.
#include "core/base/ImageMetadata.h"
#include "core/base/PathUtf8.h"

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace pp::core {
namespace {

/** The head of a PNG `width` x `height`: the signature and IHDR (all ReadImageHeader reads). */
std::vector<uint8_t> PngHead(const uint32_t width, const uint32_t height) {
  std::vector<uint8_t> png = {0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 'I', 'H', 'D', 'R'};
  for (const uint32_t value : {width, height}) {
    for (int shift = 24; shift >= 0; shift -= 8) {
      png.push_back(static_cast<uint8_t>(value >> shift));
    }
  }
  png.insert(png.end(), {0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}); // depth, colour, …, CRC
  return png;
}

class ImageMetadataPathTest : public ::testing::Test {
protected:
  void SetUp() override {
    dir_ = std::filesystem::temp_directory_path() /
           ("pp_image_path_" + std::to_string(reinterpret_cast<uintptr_t>(this)));
    std::filesystem::remove_all(dir_);
    std::filesystem::create_directories(dir_);
    // "照片 我的🎵.png": a CJK name with an emoji, as a picker or a drop hands it over (UTF-8).
    path_ = PathToUtf8(dir_ / PathFromUtf8("\xE7\x85\xA7\xE7\x89\x87 \xE6\x88\x91\xE7\x9A\x84\xF0\x9F\x8E\xB5.png"));
    const std::vector<uint8_t> head = PngHead(640, 480);
    std::ofstream out(PathFromUtf8(path_), std::ios::binary);
    out.write(reinterpret_cast<const char*>(head.data()), static_cast<std::streamsize>(head.size()));
  }
  void TearDown() override { std::filesystem::remove_all(dir_); }

  std::filesystem::path dir_;
  std::string path_; ///< UTF-8
};

TEST_F(ImageMetadataPathTest, AHeaderIsReadUnderANonAsciiName) {
  ASSERT_TRUE(std::filesystem::exists(PathFromUtf8(path_)));
  const auto header = ReadImageHeader(path_);
  ASSERT_TRUE(header.has_value());
  EXPECT_EQ(header->width, 640);
  EXPECT_EQ(header->height, 480);
}

TEST_F(ImageMetadataPathTest, TheKindAndThePixelCapAreReadUnderANonAsciiName) {
  EXPECT_EQ(ImageKindOfFile(path_), ImageKind::Png);
  EXPECT_TRUE(ImageWithinPixelCap(path_, 640 * 480));
  EXPECT_FALSE(ImageWithinPixelCap(path_, 640 * 480 - 1));
}

} // namespace
} // namespace pp::core
