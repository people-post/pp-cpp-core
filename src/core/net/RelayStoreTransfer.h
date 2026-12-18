#pragma once

#include "core/crypto/blob/BlobId.h"
#include "core/net/RelayAudience.h"
#include "core/net/RelayStore.h"

#include "common/Error.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/** The store's bytes protocol (pp-specs contracts/relay/STORE.md § The bytes), of Amp's Bulk class. */
inline constexpr std::string_view kRelayStoreProtocol = "/pp/relay-store/1.0.0";
/** Each side waits this long for the next message, counted afresh from each one. */
inline constexpr std::chrono::milliseconds kStoreMessageTimeout{8000};
/** Chunks a client keeps unanswered (put) or asked and not answered (get). */
inline constexpr size_t kStoreMaxInFlight = 4;

/**
 * One channel of `/pp/relay-store/1.0.0` to the relay: Amp delimits its messages, the only framing. One channel holds
 * one transfer. The consumer implements it over its Amp session. Blocking: worker threads only.
 */
class IStoreChannel {
public:
  virtual ~IStoreChannel() = default;
  /** Sends one message (a JSON object's UTF-8, or a chunk's bytes). An error when the channel is gone. */
  virtual Roe<void> Send(std::span<const uint8_t> message) = 0;
  /** The next message, waiting at most `timeout`; an error on a timeout or a closed channel. */
  virtual Roe<std::vector<uint8_t>> Receive(std::chrono::milliseconds timeout) = 0;
  /** Ends the channel (also on destruction). */
  virtual void Close() = 0;
};

/** What opening a channel gave: one, or none because the link to the relay is relayed through another node. */
struct StoreChannelOpened {
  std::unique_ptr<IStoreChannel> channel;
  /** The link is relayed: no channel was opened (STORE.md § Only on a direct link). */
  bool relayed = false;
};

/**
 * Opens channels to one relay. The consumer checks the kind of the link it would use before it opens one; on a
 * relayed link it opens none and says so. An error when the relay cannot be reached.
 */
class IStoreChannelOpener {
public:
  virtual ~IStoreChannelOpener() = default;
  virtual Roe<StoreChannelOpened> Open() = 0;
};

/** A blob's bytes by chunk, for a put. */
class IStoreChunkSource {
public:
  virtual ~IStoreChunkSource() = default;
  /** Chunk `index`'s bytes: exactly `size` of them (BlobChunkSize). */
  virtual Roe<std::vector<uint8_t>> ReadChunk(uint64_t index, uint64_t size) = 0;
};

/** Where a get writes a blob's checked chunks. */
class IStoreChunkSink {
public:
  virtual ~IStoreChunkSink() = default;
  /** Before the first chunk: the blob is `byte_length` long (the relay's word, within the caller's bounds). */
  virtual Roe<void> Prepare(uint64_t byte_length) = 0;
  /** Chunk `index`, checked against the id. */
  virtual Roe<void> WriteChunk(uint64_t index, std::span<const uint8_t> bytes) = 0;
};

/** A file's chunks, read at their offsets. */
class FileChunkSource : public IStoreChunkSource {
public:
  explicit FileChunkSource(std::filesystem::path path) : path_(std::move(path)) {}
  Roe<std::vector<uint8_t>> ReadChunk(uint64_t index, uint64_t size) override;

private:
  std::filesystem::path path_;
};

/**
 * Writes chunks into a file at their offsets. Prepare creates the file when it is missing and sets its size, keeping
 * what is there (a resumed fetch keeps the chunks it has); each chunk is flushed.
 */
class FileChunkSink : public IStoreChunkSink {
public:
  explicit FileChunkSink(std::filesystem::path path) : path_(std::move(path)) {}
  Roe<void> Prepare(uint64_t byte_length) override;
  Roe<void> WriteChunk(uint64_t index, std::span<const uint8_t> bytes) override;

private:
  std::filesystem::path path_;
};

/** How a transfer reports and stops. Both optional; called on the transfer's thread. */
struct StoreTransferControl {
  /** Chunks done (sent and taken, or fetched and checked) of those the transfer set out to move. */
  std::function<void(uint64_t done, uint64_t total)> progress;
  /** True to stop: the transfer closes its channel at the next message and says it was cancelled. */
  std::function<bool()> cancelled;
  std::chrono::milliseconds timeout = kStoreMessageTimeout;
};

/** The tree of a file's bytes, read 1 MiB at a time (`cancelled` checked between chunks; an error when it is). */
Roe<BlobTree> BlobTreeOfFile(const std::filesystem::path& path, const std::function<bool()>& cancelled = {});

/** How a put ended. */
struct StorePutResult {
  /** A relay's refusal, or this client's own (kStoreUnavailable `relayed` for a relayed link). */
  StoreOutcome outcome;
  /** The relay has the whole blob. */
  bool complete = false;
  /** The chunks still missing, as last told. */
  uint64_t need_count = 0;
  bool cancelled = false;
};

/** How a get ended. */
struct StoreGetResult {
  /**
   * A relay's refusal, or this client's own: kWrongLength (the open's length is not the one expected, or past the
   * caller's bound), kBadChunk with `chunk` (a chunk failed the check: the transfer ended, use another source),
   * kBlobDamaged with `chunk` (the relay lost that chunk; the others were fetched), kNewerId.
   */
  StoreOutcome outcome;
  /** The relay's word for the blob's length (0 before its open answered). */
  uint64_t byte_length = 0;
  /** Each chunk the sink holds, checked: those given at the start and those fetched. */
  std::vector<bool> have;
  bool cancelled = false;
  bool complete() const;
};

/** What a get takes besides the id and the sink. */
struct StoreGetOptions {
  /** The length the caller was told (a file reference's): any other is refused before space is taken. */
  std::optional<uint64_t> expected_length;
  /** The largest blob the caller takes (0: no bound). */
  uint64_t max_length = 0;
  /** The chunks the sink already holds, checked (a resume); empty for none. */
  std::vector<bool> have;
};

/**
 * Moves a blob's bytes on `/pp/relay-store/1.0.0` (STORE.md § The bytes). Signed opens are signed for the audience
 * (the relay's PeerId) by the account key; a get with no account is the unsigned open (a blob anyone may read).
 * Resume is a fresh call: a put's open answers what is still needed; a get is given the chunks it has.
 * Blocking: a worker thread.
 */
class RelayStoreTransfer {
public:
  RelayStoreTransfer(std::shared_ptr<IStoreChannelOpener> opener, std::shared_ptr<IRelayAudience> audience,
                     std::string account_id, RelayAuthSigner sign);

  /**
   * Puts the chunks the relay needs of `tree`'s blob, read from `source`; the account holds it (store-hold first).
   * Opens again while the relay still needs chunks past the open's first 64 ranges. An error when the channel fails
   * or an answer does not read: try again with a fresh call.
   */
  Roe<StorePutResult> Put(const BlobTree& tree, IStoreChunkSource& source, int64_t timestamp,
                          const StoreTransferControl& control = {});

  /**
   * Gets `blob_id` into `sink`: the chunks not in `options.have`, each checked against the id before it is written.
   * `signed_open` false asks with the unsigned open. An error when the channel fails or an answer does not read.
   */
  Roe<StoreGetResult> Get(const BlobId& blob_id, IStoreChunkSink& sink, bool signed_open, int64_t timestamp,
                          const StoreGetOptions& options = {}, const StoreTransferControl& control = {});

private:
  /** Opens a channel and sends the open for `op`; the open's outcome and body, or the channel's error. */
  struct Opened;
  Roe<Opened> OpenFor(std::string_view op, const BlobId& blob_id, bool signed_open, int64_t timestamp,
                      const StoreTransferControl& control);

  std::shared_ptr<IStoreChannelOpener> opener_;
  std::shared_ptr<IRelayAudience> audience_;
  std::string account_id_;
  RelayAuthSigner sign_;
};

// The channel's messages (STORE.md § The bytes; the relay's are the relay protocol's answer frame), for a relay and
// tests: the open, a client's chunk header or ask, and the relay's answer frame.
Object StoreOpenFrame(std::string_view op, const Object& body);
Object StoreChunkHeader(uint64_t chunk, std::span<const BlobHash> proof);
Object StoreChunkAsk(uint64_t chunk);
Object StoreAnswerFrame(long status, std::string_view code, const Object& body);

} // namespace pp::core
