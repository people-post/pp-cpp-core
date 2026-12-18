#pragma once

#include "crypto/Sha256.h"

#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core {

/**
 * A blob's id (pp-specs contracts/relay/STORE.md § The blob id): the Merkle tree hash of its 1 MiB chunks, with its
 * length bound in. In pp_core_blob_id, which links pp-cpp-common and pp-cpp-crypto alone: a store and its readers
 * take it without the rest of pp-cpp-core.
 *
 *   chunk_i = bytes [i × 1048576, min((i + 1) × 1048576, byte_length))
 *   n       = max(1, ⌈byte_length / 1048576⌉)
 *   leaf_i  = SHA-256(00 ‖ chunk_i)          node = SHA-256(01 ‖ left ‖ right)
 *   root    = the tree hash of leaf_0 … leaf_{n−1}, in the shape of RFC 6962 § 2.1
 *   id      = 01 ‖ SHA-256(02 ‖ u64 BE byte_length ‖ root)                         33 bytes
 *
 * Written `blob:` + base64url without padding; in signed bytes, the 33 bytes.
 */
inline constexpr std::string_view kBlobIdPrefix = "blob:";
inline constexpr size_t kBlobIdBytes = 33;
/** The id's text length: the prefix and 44 characters. */
inline constexpr size_t kBlobIdTextLength = 49;
/** The scheme this code knows: SHA-256, leaves of 1 MiB. `00` is never valid; any other is newer than this reader. */
inline constexpr uint8_t kBlobIdScheme = 1;
inline constexpr uint64_t kBlobChunkBytes = 1048576;

/** A leaf, node or root hash of the tree. */
using BlobHash = std::array<uint8_t, 32>;

/**
 * A blob id. A default-constructed one is **none** (`empty()`). Any other holds 33 bytes whose first, the scheme, is not
 * 0. An id of a scheme this code does not know (`known()` false) is kept, compared and written as any other, but
 * nothing can be checked against it: the caller says the id is newer than itself (a relay: `relay_upgrade_required`).
 */
class BlobId {
public:
  BlobId() = default;

  /** The id of 33 raw bytes (a signed field); nullopt for another size or scheme 0. */
  static std::optional<BlobId> FromRaw(std::span<const uint8_t> raw);
  /**
   * The id `text` writes: `blob:` and exactly 44 base64url characters that decode to 33 bytes and encode back to the
   * same text, scheme not 0. Anything else: nullopt. A known prefix with an unknown scheme parses (`known()` false).
   */
  static std::optional<BlobId> Parse(std::string_view text);
  /** The id of a whole blob's bytes (the builder below, fed once). */
  static BlobId Of(std::span<const uint8_t> bytes);
  /** The id of a blob of `byte_length` bytes whose tree hash is `root`: `01 ‖ SHA-256(02 ‖ u64 BE len ‖ root)`. */
  static BlobId OfRoot(uint64_t byte_length, const BlobHash& root);

  bool empty() const { return raw_[0] == 0; }
  /** The scheme byte (0 when empty). */
  uint8_t scheme() const { return raw_[0]; }
  /** The scheme is the one this code knows: chunks can be checked against it. */
  bool known() const { return raw_[0] == kBlobIdScheme; }
  /** The 33 bytes (all zero when empty). */
  const std::array<uint8_t, kBlobIdBytes>& raw() const { return raw_; }
  /** `blob:…`; "" when empty. */
  std::string ToString() const;

  auto operator<=>(const BlobId&) const = default;
  bool operator==(const BlobId&) const = default;

private:
  std::array<uint8_t, kBlobIdBytes> raw_{};
};

/** The number of chunks of a blob of `byte_length` bytes: at least 1, computed without overflow. */
uint64_t BlobChunkCount(uint64_t byte_length);
/** The size of chunk `index` of a blob of `byte_length` bytes; 0 for an index at or past the count. */
uint64_t BlobChunkSize(uint64_t byte_length, uint64_t index);
/** The number of hashes in chunk `index`'s audit path in a tree of `chunk_count` leaves (0 for one leaf). */
size_t BlobProofLength(uint64_t index, uint64_t chunk_count);

BlobHash BlobLeafHash(std::span<const uint8_t> chunk);
BlobHash BlobNodeHash(const BlobHash& left, const BlobHash& right);
/** The tree hash of `leaves` (at least one), in RFC 6962's shape. */
BlobHash BlobRootOf(std::span<const BlobHash> leaves);
/** Leaf `index`'s audit path in the tree of `leaves`, leaf to root in RFC 6962's order; empty for a bad index. */
std::vector<BlobHash> BlobAuditPath(std::span<const BlobHash> leaves, uint64_t index);

/** Why a chunk does not check against an id, in the order the checker tests (STORE.md § Checking one chunk). */
enum class BlobChunkCheck {
  kOk,
  /** The id's scheme is not one this code knows: newer than this reader. Nothing else was tested. */
  kUnknownScheme,
  /** The index is at or past the chunk count of `byte_length`; nothing was hashed. */
  kIndexOutOfRange,
  /** The chunk is not the size its index and `byte_length` give. */
  kWrongSize,
  /** The path does not have the number of hashes the index and the chunk count need. */
  kWrongPathLength,
  /** The root rebuilt along the path, bound to `byte_length`, is not the id. */
  kMismatch,
};

/** Checks chunk `index` of a blob of `byte_length` bytes against `id`, with its audit path `path`. */
BlobChunkCheck CheckBlobChunk(const BlobId& id, uint64_t byte_length, uint64_t index, std::span<const uint8_t> chunk,
                              std::span<const BlobHash> path);

/** A path as the store protocol writes it: each hash in base64url without padding (43 characters). */
std::vector<std::string> BlobProofText(std::span<const BlobHash> path);
/** A written path's hashes; nullopt when any is not exactly a 32-byte hash's canonical text. */
std::optional<std::vector<BlobHash>> ReadBlobProof(std::span<const std::string> text);

/**
 * A whole blob's tree: its length and leaf hashes, and from them its id and each chunk's audit path. What a sender
 * keeps to put the chunks a relay needs; 32 bytes per MiB.
 */
class BlobTree {
public:
  /** The tree of a blob of `byte_length` bytes with these leaves; nullopt when their number is not its chunk count. */
  static std::optional<BlobTree> FromLeaves(uint64_t byte_length, std::vector<BlobHash> leaves);

  uint64_t byte_length() const { return byte_length_; }
  uint64_t chunk_count() const { return leaves_.size(); }
  const std::vector<BlobHash>& leaves() const { return leaves_; }
  const BlobHash& root() const { return root_; }
  const BlobId& id() const { return id_; }
  /** Chunk `index`'s audit path; empty for an index at or past the count (or for the one chunk of a one-chunk blob). */
  std::vector<BlobHash> ProofOf(uint64_t index) const { return BlobAuditPath(leaves_, index); }

private:
  BlobTree() = default;
  uint64_t byte_length_ = 0;
  std::vector<BlobHash> leaves_;
  BlobHash root_{};
  BlobId id_;
};

/**
 * A blob's tree, built from its bytes fed in pieces of any size (a file read in parts, a download as it arrives). It
 * hashes each chunk as it fills and keeps only the leaf hashes and the chunk being filled. Copyable.
 */
class BlobIdBuilder {
public:
  BlobIdBuilder();

  BlobIdBuilder& Update(std::span<const uint8_t> bytes);
  /** The bytes fed so far. */
  uint64_t byte_length() const { return byte_length_; }
  /** The tree of everything fed; the builder starts afresh after. */
  BlobTree Finish();

private:
  void CloseChunk();

  uint64_t byte_length_ = 0;
  /** The bytes of the chunk being filled. */
  uint64_t in_chunk_ = 0;
  std::vector<BlobHash> leaves_;
  /** The running hash of the chunk being filled, `00` already fed. */
  ::pp::crypto::Sha256 chunk_;
};

} // namespace pp::core
