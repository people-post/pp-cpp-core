#include "core/crypto/blob/BlobId.h"

#include "crypto/SodiumUtil.h"

#include <algorithm>

namespace pp::core {

namespace {

constexpr uint8_t kLeafTag = 0x00;
constexpr uint8_t kNodeTag = 0x01;
constexpr uint8_t kIdTag = 0x02;

/** The largest power of two strictly below `n` (n ≥ 2): where RFC 6962 splits a list of n leaves. */
uint64_t SplitOf(const uint64_t n) {
  uint64_t k = 1;
  while (k < n - k) {
    k <<= 1;
  }
  return k;
}

BlobHash ToHash(const ::pp::crypto::Sha256::Digest& digest) {
  BlobHash out;
  std::copy(digest.begin(), digest.end(), out.begin());
  return out;
}

BlobHash RootOfRange(const std::span<const BlobHash> leaves) {
  if (leaves.size() == 1) {
    return leaves[0];
  }
  const uint64_t k = SplitOf(leaves.size());
  return BlobNodeHash(RootOfRange(leaves.first(k)), RootOfRange(leaves.subspan(k)));
}

void PathOfRange(const std::span<const BlobHash> leaves, const uint64_t index, std::vector<BlobHash>& out) {
  if (leaves.size() == 1) {
    return;
  }
  const uint64_t k = SplitOf(leaves.size());
  if (index < k) {
    PathOfRange(leaves.first(k), index, out);
    out.push_back(RootOfRange(leaves.subspan(k)));
  } else {
    PathOfRange(leaves.subspan(k), index - k, out);
    out.push_back(RootOfRange(leaves.first(k)));
  }
}

} // namespace

std::optional<BlobId> BlobId::FromRaw(const std::span<const uint8_t> raw) {
  if (raw.size() != kBlobIdBytes || raw[0] == 0) {
    return std::nullopt;
  }
  BlobId id;
  std::copy(raw.begin(), raw.end(), id.raw_.begin());
  return id;
}

std::optional<BlobId> BlobId::Parse(const std::string_view text) {
  if (text.size() != kBlobIdTextLength || text.substr(0, kBlobIdPrefix.size()) != kBlobIdPrefix) {
    return std::nullopt;
  }
  const std::string encoded(text.substr(kBlobIdPrefix.size()));
  const auto decoded = ::pp::crypto::Base64UrlDecode(encoded);
  if (!decoded || decoded.value().size() != kBlobIdBytes || ::pp::crypto::Base64UrlEncode(decoded.value()) != encoded) {
    return std::nullopt;
  }
  return FromRaw(decoded.value());
}

BlobId BlobId::Of(const std::span<const uint8_t> bytes) {
  BlobIdBuilder builder;
  builder.Update(bytes);
  return builder.Finish().id();
}

BlobId BlobId::OfRoot(const uint64_t byte_length, const BlobHash& root) {
  uint8_t head[9] = {kIdTag};
  for (int i = 0; i < 8; ++i) {
    head[1 + i] = static_cast<uint8_t>(byte_length >> (56 - 8 * i));
  }
  ::pp::crypto::Sha256 hash;
  hash.Update(head).Update(root);
  const auto digest = hash.Final();
  BlobId id;
  id.raw_[0] = kBlobIdScheme;
  std::copy(digest.begin(), digest.end(), id.raw_.begin() + 1);
  return id;
}

std::string BlobId::ToString() const {
  if (empty()) {
    return "";
  }
  return std::string(kBlobIdPrefix) + ::pp::crypto::Base64UrlEncode(::pp::crypto::ByteVector(raw_.begin(), raw_.end()));
}

uint64_t BlobChunkCount(const uint64_t byte_length) {
  const uint64_t n = byte_length / kBlobChunkBytes + (byte_length % kBlobChunkBytes != 0 ? 1 : 0);
  return std::max<uint64_t>(n, 1);
}

uint64_t BlobChunkSize(const uint64_t byte_length, const uint64_t index) {
  const uint64_t n = BlobChunkCount(byte_length);
  if (index >= n) {
    return 0;
  }
  return index + 1 < n ? kBlobChunkBytes : byte_length - (n - 1) * kBlobChunkBytes;
}

size_t BlobProofLength(uint64_t index, uint64_t chunk_count) {
  size_t length = 0;
  while (chunk_count > 1) {
    const uint64_t k = SplitOf(chunk_count);
    if (index < k) {
      chunk_count = k;
    } else {
      index -= k;
      chunk_count -= k;
    }
    ++length;
  }
  return length;
}

BlobHash BlobLeafHash(const std::span<const uint8_t> chunk) {
  const uint8_t tag = kLeafTag;
  ::pp::crypto::Sha256 hash;
  hash.Update({&tag, 1}).Update(chunk);
  return ToHash(hash.Final());
}

BlobHash BlobNodeHash(const BlobHash& left, const BlobHash& right) {
  const uint8_t tag = kNodeTag;
  ::pp::crypto::Sha256 hash;
  hash.Update({&tag, 1}).Update(left).Update(right);
  return ToHash(hash.Final());
}

BlobHash BlobRootOf(const std::span<const BlobHash> leaves) {
  if (leaves.empty()) {
    return BlobLeafHash({});
  }
  return RootOfRange(leaves);
}

std::vector<BlobHash> BlobAuditPath(const std::span<const BlobHash> leaves, const uint64_t index) {
  std::vector<BlobHash> path;
  if (index < leaves.size()) {
    PathOfRange(leaves, index, path); // the deepest sibling is appended first: leaf to root
  }
  return path;
}

BlobChunkCheck CheckBlobChunk(const BlobId& id, const uint64_t byte_length, const uint64_t index,
                              const std::span<const uint8_t> chunk, const std::span<const BlobHash> path) {
  if (!id.known()) {
    return BlobChunkCheck::kUnknownScheme;
  }
  const uint64_t n = BlobChunkCount(byte_length);
  if (index >= n) {
    return BlobChunkCheck::kIndexOutOfRange;
  }
  if (chunk.size() != BlobChunkSize(byte_length, index)) {
    return BlobChunkCheck::kWrongSize;
  }
  if (path.size() != BlobProofLength(index, n)) {
    return BlobChunkCheck::kWrongPathLength;
  }
  // RFC 9162 § 2.1.3.2: fold the path from the leaf up; fn is the node's index on its level, sn the last index.
  BlobHash root = BlobLeafHash(chunk);
  uint64_t fn = index;
  uint64_t sn = n - 1;
  for (const BlobHash& sibling : path) {
    if ((fn & 1) != 0 || fn == sn) {
      root = BlobNodeHash(sibling, root);
      while ((fn & 1) == 0 && fn != 0) {
        fn >>= 1;
        sn >>= 1;
      }
    } else {
      root = BlobNodeHash(root, sibling);
    }
    fn >>= 1;
    sn >>= 1;
  }
  if (sn != 0 || BlobId::OfRoot(byte_length, root) != id) {
    return BlobChunkCheck::kMismatch;
  }
  return BlobChunkCheck::kOk;
}

std::vector<std::string> BlobProofText(const std::span<const BlobHash> path) {
  std::vector<std::string> out;
  out.reserve(path.size());
  for (const BlobHash& hash : path) {
    out.push_back(::pp::crypto::Base64UrlEncode(::pp::crypto::ByteVector(hash.begin(), hash.end())));
  }
  return out;
}

std::optional<std::vector<BlobHash>> ReadBlobProof(const std::span<const std::string> text) {
  std::vector<BlobHash> out;
  out.reserve(text.size());
  for (const std::string& item : text) {
    const auto decoded = ::pp::crypto::Base64UrlDecode(item);
    if (!decoded || decoded.value().size() != sizeof(BlobHash) ||
        ::pp::crypto::Base64UrlEncode(decoded.value()) != item) {
      return std::nullopt;
    }
    BlobHash hash;
    std::copy(decoded.value().begin(), decoded.value().end(), hash.begin());
    out.push_back(hash);
  }
  return out;
}

std::optional<BlobTree> BlobTree::FromLeaves(const uint64_t byte_length, std::vector<BlobHash> leaves) {
  if (leaves.size() != BlobChunkCount(byte_length)) {
    return std::nullopt;
  }
  BlobTree tree;
  tree.byte_length_ = byte_length;
  tree.root_ = BlobRootOf(leaves);
  tree.id_ = BlobId::OfRoot(byte_length, tree.root_);
  tree.leaves_ = std::move(leaves);
  return tree;
}

BlobIdBuilder::BlobIdBuilder() {
  const uint8_t tag = kLeafTag;
  chunk_.Update({&tag, 1});
}

void BlobIdBuilder::CloseChunk() {
  leaves_.push_back(ToHash(chunk_.Final()));
  const uint8_t tag = kLeafTag;
  chunk_.Update({&tag, 1});
  in_chunk_ = 0;
}

BlobIdBuilder& BlobIdBuilder::Update(std::span<const uint8_t> bytes) {
  while (!bytes.empty()) {
    if (in_chunk_ == kBlobChunkBytes) {
      CloseChunk(); // only once more bytes come: the last chunk is never empty unless the blob is
    }
    const size_t take = static_cast<size_t>(std::min<uint64_t>(bytes.size(), kBlobChunkBytes - in_chunk_));
    chunk_.Update(bytes.first(take));
    in_chunk_ += take;
    byte_length_ += take;
    bytes = bytes.subspan(take);
  }
  return *this;
}

BlobTree BlobIdBuilder::Finish() {
  CloseChunk();
  std::optional<BlobTree> tree = BlobTree::FromLeaves(byte_length_, std::move(leaves_));
  leaves_.clear();
  byte_length_ = 0;
  return std::move(*tree);
}

} // namespace pp::core
