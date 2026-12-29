#include "core/base/Gcc12FalseWarnings.h"
#include "core/crypto/blob/BlobId.h"

#include "crypto/Sha256.h"

#include <gtest/gtest.h>

#include <cstdint>
#include <limits>
#include <string>
#include <vector>

namespace pp::core {
namespace {

constexpr uint64_t kC = kBlobChunkBytes;

/** Byte k is k mod 251 (STORE.md § Vector cases). */
std::vector<uint8_t> Pattern(const uint64_t length) {
  std::vector<uint8_t> out(length);
  for (uint64_t k = 0; k < length; ++k) {
    out[k] = static_cast<uint8_t>(k % 251);
  }
  return out;
}

std::span<const uint8_t> ChunkOf(const std::vector<uint8_t>& bytes, const uint64_t index) {
  const uint64_t from = index * kC;
  return std::span<const uint8_t>(bytes).subspan(from, BlobChunkSize(bytes.size(), index));
}

// The ids of the pattern at the vector lengths, from an independent implementation (Python hashlib).
TEST(BlobIdTest, MatchesAnIndependentImplementation) {
  const std::vector<std::pair<uint64_t, std::string>> cases = {
      {0, "blob:AcDlDw2Q1uL-oeb1PU91jtX8kDWjmajrIVwpxv8-oFQl"},
      {1, "blob:Ae6Ky5yyDq9LgH71huVSd02APMPdg3vybp9QlQDMJgS9"},
      {kC, "blob:AUDvoQMdUGuyE0glu2KwTQeQUA7r74lu8Yy2Mm3_spUm"},
      {kC + 1, "blob:AavrUJ4oTSNCLhKs_pRowBI-Nur7EBFcfsZvO72IywRG"},
      {3 * kC, "blob:ASvHKiIR12WUVVGQbHsleIR8oDd64IU2IQveoAbVsnmF"},
      {5 * kC, "blob:AUyd8XvlIIcpfKj8uL73-kN1phRlaL83gcBA8VYWR3VQ"},
  };
  for (const auto& [length, text] : cases) {
    EXPECT_EQ(BlobId::Of(Pattern(length)).ToString(), text) << length;
  }
}

TEST(BlobIdTest, TheEmptyBlobHasOneEmptyLeaf) {
  const uint8_t leaf_tag = 0;
  const auto leaf = ::pp::crypto::Sha256::Hash({&leaf_tag, 1});
  std::vector<uint8_t> id_input = {2, 0, 0, 0, 0, 0, 0, 0, 0};
  id_input.insert(id_input.end(), leaf.begin(), leaf.end());
  const auto digest = ::pp::crypto::Sha256::Hash(id_input);
  std::vector<uint8_t> expected = {1};
  expected.insert(expected.end(), digest.begin(), digest.end());
  const BlobId id = BlobId::Of({});
  EXPECT_EQ(std::vector<uint8_t>(id.raw().begin(), id.raw().end()), expected);
  EXPECT_EQ(BlobChunkCount(0), 1u);
  EXPECT_EQ(BlobChunkSize(0, 0), 0u);
}

TEST(BlobIdTest, FedInPiecesIsFedWhole) {
  for (const uint64_t length : {uint64_t{0}, uint64_t{1}, kC - 1, kC, kC + 1, 3 * kC, 5 * kC + 7}) {
    const std::vector<uint8_t> bytes = Pattern(length);
    const BlobId whole = BlobId::Of(bytes);
    for (const size_t piece : {size_t{1000}, size_t{65536}, size_t{kC}, size_t{kC + 3}}) {
      BlobIdBuilder builder;
      for (size_t at = 0; at < bytes.size(); at += piece) {
        builder.Update(std::span<const uint8_t>(bytes).subspan(at, std::min(piece, bytes.size() - at)));
      }
      EXPECT_EQ(builder.byte_length(), length);
      const BlobTree tree = builder.Finish();
      EXPECT_EQ(tree.id(), whole) << length << " in pieces of " << piece;
      EXPECT_EQ(tree.chunk_count(), BlobChunkCount(length));
      EXPECT_EQ(builder.byte_length(), 0u);
    }
  }
}

TEST(BlobIdTest, TheBuilderStartsAfreshAfterFinish) {
  BlobIdBuilder builder;
  builder.Update(Pattern(kC + 5));
  (void)builder.Finish();
  builder.Update(Pattern(1));
  EXPECT_EQ(builder.Finish().id(), BlobId::Of(Pattern(1)));
}

TEST(BlobIdTest, ChunkCountAndSizes) {
  EXPECT_EQ(BlobChunkCount(1), 1u);
  EXPECT_EQ(BlobChunkCount(kC), 1u);
  EXPECT_EQ(BlobChunkCount(kC + 1), 2u);
  EXPECT_EQ(BlobChunkCount(std::numeric_limits<uint64_t>::max()), uint64_t{1} << 44);
  EXPECT_EQ(BlobChunkSize(kC + 1, 0), kC);
  EXPECT_EQ(BlobChunkSize(kC + 1, 1), 1u);
  EXPECT_EQ(BlobChunkSize(kC + 1, 2), 0u);
  EXPECT_EQ(BlobChunkSize(3 * kC, 2), kC);
}

TEST(BlobIdTest, ProofLengthsAreTheAuditPaths) {
  for (uint64_t n = 1; n <= 40; ++n) {
    std::vector<BlobHash> leaves(n);
    for (uint64_t i = 0; i < n; ++i) {
      leaves[i][0] = static_cast<uint8_t>(i);
    }
    for (uint64_t i = 0; i < n; ++i) {
      EXPECT_EQ(BlobAuditPath(leaves, i).size(), BlobProofLength(i, n)) << i << " of " << n;
    }
    EXPECT_TRUE(BlobAuditPath(leaves, n).empty());
  }
  EXPECT_EQ(BlobProofLength(0, 1), 0u);
  EXPECT_EQ(BlobProofLength(4, 5), 1u); // the fifth leaf joins the first four's root
  EXPECT_EQ(BlobProofLength(0, 5), 3u);
}

TEST(BlobIdTest, EveryChunkChecksWithItsProof) {
  for (const uint64_t length : {uint64_t{0}, uint64_t{1}, kC, 3 * kC, 5 * kC, 5 * kC + 7}) {
    const std::vector<uint8_t> bytes = Pattern(length);
    BlobIdBuilder builder;
    const BlobTree tree = builder.Update(bytes).Finish();
    for (uint64_t i = 0; i < tree.chunk_count(); ++i) {
      const auto proof = tree.ProofOf(i);
      EXPECT_EQ(CheckBlobChunk(tree.id(), length, i, ChunkOf(bytes, i), proof), BlobChunkCheck::kOk)
          << length << " chunk " << i;
      const auto text = BlobProofText(proof);
      const auto read = ReadBlobProof(text);
      ASSERT_TRUE(read.has_value());
      EXPECT_EQ(*read, proof);
    }
  }
}

TEST(BlobIdTest, TheCheckRefusesInOrder) {
  const uint64_t length = 5 * kC + 7;
  const std::vector<uint8_t> bytes = Pattern(length);
  const BlobTree tree = BlobIdBuilder().Update(bytes).Finish();
  const auto proof = tree.ProofOf(2);
  const auto chunk = ChunkOf(bytes, 2);

  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 6, chunk, proof), BlobChunkCheck::kIndexOutOfRange);
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 2, chunk.first(kC - 1), proof), BlobChunkCheck::kWrongSize);
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 5, chunk, tree.ProofOf(5)), BlobChunkCheck::kWrongSize);

  auto longer = proof;
  longer.push_back(proof.back());
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 2, chunk, longer), BlobChunkCheck::kWrongPathLength);
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 2, chunk, std::span(proof).first(proof.size() - 1)),
            BlobChunkCheck::kWrongPathLength);

  std::vector<uint8_t> flipped(chunk.begin(), chunk.end());
  flipped[100] ^= 1;
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 2, flipped, proof), BlobChunkCheck::kMismatch);
  auto bad_proof = proof;
  bad_proof[0][0] ^= 1;
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 2, chunk, bad_proof), BlobChunkCheck::kMismatch);
  // Another chunk's proof at this index, and this chunk at another index of the same shape.
  EXPECT_EQ(CheckBlobChunk(tree.id(), length, 3, chunk, proof), BlobChunkCheck::kMismatch);
  // The length is bound in: the same root at another length (same chunk count, same sizes up to the last) fails.
  EXPECT_EQ(CheckBlobChunk(tree.id(), length + 1, 2, chunk, proof), BlobChunkCheck::kMismatch);

  auto raw = tree.id().raw();
  raw[0] = 2;
  const auto newer = BlobId::FromRaw(raw);
  ASSERT_TRUE(newer.has_value());
  EXPECT_FALSE(newer->known());
  EXPECT_EQ(CheckBlobChunk(*newer, length, 2, chunk, proof), BlobChunkCheck::kUnknownScheme);
}

TEST(BlobIdTest, TextRoundTripsAndRefusesOtherForms) {
  const BlobId id = BlobId::Of(Pattern(3));
  const std::string text = id.ToString();
  EXPECT_EQ(text.size(), kBlobIdTextLength);
  ASSERT_TRUE(BlobId::Parse(text).has_value());
  EXPECT_EQ(*BlobId::Parse(text), id);

  EXPECT_FALSE(BlobId::Parse(text + "=").has_value());
  // GCC 12: a string literal + std::string (GCC 13 does not warn)
  PP_CORE_GCC12_FALSE_WARNING_BEGIN("-Wrestrict")
  EXPECT_FALSE(BlobId::Parse(" " + text.substr(1)).has_value());
  PP_CORE_GCC12_FALSE_WARNING_END
  EXPECT_FALSE(BlobId::Parse("blob=" + text.substr(5)).has_value());
  EXPECT_FALSE(BlobId::Parse(text.substr(0, text.size() - 1)).has_value());
  std::string plus = text;
  plus[10] = '+';
  EXPECT_FALSE(BlobId::Parse(plus).has_value());

  auto raw = id.raw();
  raw[0] = 0;
  EXPECT_FALSE(BlobId::FromRaw(raw).has_value());
  EXPECT_FALSE(BlobId::Parse("blob:" + std::string(44, 'A')).has_value()); // scheme 0
  EXPECT_FALSE(BlobId::FromRaw(std::span(raw).first(32)).has_value());
  raw[0] = 7;
  const auto newer = BlobId::FromRaw(raw);
  ASSERT_TRUE(newer.has_value());
  EXPECT_EQ(BlobId::Parse(newer->ToString()), newer); // an unknown scheme parses

  EXPECT_TRUE(BlobId().empty());
  EXPECT_EQ(BlobId().ToString(), "");
}

TEST(BlobIdTest, ReadProofRefusesNonHashes) {
  const std::vector<std::string> short_one = {std::string(42, 'A')};
  EXPECT_FALSE(ReadBlobProof(short_one).has_value());
  const std::vector<std::string> spare_bits = {std::string(42, 'A') + "B"}; // the last character's spare bits set
  EXPECT_FALSE(ReadBlobProof(spare_bits).has_value());
  const std::vector<std::string> zero = {std::string(42, 'A') + "A"};
  EXPECT_TRUE(ReadBlobProof(zero).has_value());
  EXPECT_TRUE(ReadBlobProof(std::vector<std::string>{}).has_value());
}

TEST(BlobIdTest, TreeFromLeavesNeedsTheChunkCount) {
  const BlobTree tree = BlobIdBuilder().Update(Pattern(3 * kC)).Finish();
  EXPECT_FALSE(BlobTree::FromLeaves(3 * kC + 1, tree.leaves()).has_value());
  const auto again = BlobTree::FromLeaves(3 * kC, tree.leaves());
  ASSERT_TRUE(again.has_value());
  EXPECT_EQ(again->id(), tree.id());
}

} // namespace
} // namespace pp::core
