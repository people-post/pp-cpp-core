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

class StoreCarrier;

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
  /**
   * True to stop: the transfer says it was cancelled. On Amp it closes its channel at the next message; over HTTPS it
   * looks every 100 ms while it waits, and ends the requests in flight at once.
   */
  std::function<bool()> cancelled;
  /** On Amp, how long each side waits for the next message. Over HTTPS a request ends when it stalls instead. */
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
 * The store over HTTPS at one relay (STORE.md § Over HTTPS): the bytes go as requests under its base URL, the four
 * calls as HttpRelayTransport's. Every link counts as direct.
 */
struct StoreHttpsBinding {
  /** The relay's base URL (`https://…`, no trailing slash), as HttpRelayTransport's. */
  std::string base_url;
  /** For a relay a contact's card named: every request https to a public address only, as HttpRelayTransport's. */
  bool public_only = false;
  /**
   * Unix milliseconds on this device's clock: an open's age (a fresh one is signed once it is 60 s old) and a chunk
   * URL's time are counted on it. Unset: the system clock.
   */
  std::function<int64_t()> now_ms;
};

/**
 * Moves a blob's bytes to and from one relay: on `/pp/relay-store/1.0.0` over Amp (STORE.md § The bytes), or over
 * HTTPS (§ Over HTTPS); the calls, the results and the outcomes are the same on both. Signed opens are signed for the
 * audience (the relay's PeerId) by the account key; a get with no account is the unsigned open (a blob anyone may
 * read). Resume is a fresh call: a put starts from what the relay still needs; a get is given the chunks it has.
 * Blocking: a worker thread.
 */
class RelayStoreTransfer {
public:
  /** On Amp: each transfer on a channel `opener` opens. */
  RelayStoreTransfer(std::shared_ptr<IStoreChannelOpener> opener, std::shared_ptr<IRelayAudience> audience,
                     std::string account_id, RelayAuthSigner sign);
  /**
   * Over HTTPS. A put starts from the hold's `need` and learns it again by sending the same hold; a chunk's bytes are
   * read from the URL the relay gives, under the reader's rules (https only; the relay's own host or a public one,
   * checked when connecting; nothing that names the reader; no redirect; no more than the chunk). A URL the reader
   * does not take, or that is refused before its last 5 s, or whose bytes do not check, gives kBadChunk with its
   * chunk (use another source); one that gets no answer at all is an error (try again). Requests have no total time
   * limit: one ends when it stalls. A relay that does not serve the store over HTTPS gives kStoreUnavailable,
   * kNotServed.
   */
  RelayStoreTransfer(StoreHttpsBinding https, std::shared_ptr<IRelayAudience> audience, std::string account_id,
                     RelayAuthSigner sign);

  /**
   * Puts the chunks the relay needs of `tree`'s blob, read from `source`; the account holds it, and `held` is its
   * `store-hold` answer (state, until, read, need). Starts from `held.need` (nothing to do when complete) and asks
   * again while the relay still needs chunks past the first 64 ranges. An error when the carriage fails or an answer
   * does not read: try again with a fresh call.
   */
  Roe<StorePutResult> Put(const BlobTree& tree, const StoreHoldAnswer& held, IStoreChunkSource& source,
                          int64_t timestamp, const StoreTransferControl& control = {});
  /**
   * As above, without the hold's answer: on Amp the open says what is needed. Over HTTPS only the hold says it, so
   * this is an error there: give the hold's answer.
   */
  Roe<StorePutResult> Put(const BlobTree& tree, IStoreChunkSource& source, int64_t timestamp,
                          const StoreTransferControl& control = {});

  /**
   * Gets `blob_id` into `sink`: the chunks not in `options.have`, each checked against the id before it is written.
   * `signed_open` false asks with the unsigned open. An error when the carriage fails or an answer does not read.
   */
  Roe<StoreGetResult> Get(const BlobId& blob_id, IStoreChunkSink& sink, bool signed_open, int64_t timestamp,
                          const StoreGetOptions& options = {}, const StoreTransferControl& control = {});

  /** Tests only: chunk URLs over plain http are read (a loopback test relay has no TLS). */
  static void SetPlainHttpChunkUrlsForTest(bool allow);

private:
  Roe<StorePutResult> PutWith(const BlobTree& tree, const StoreHoldAnswer* held, IStoreChunkSource& source,
                              int64_t timestamp, const StoreTransferControl& control);

  std::shared_ptr<const StoreCarrier> carrier_;
};

// The channel's messages (STORE.md § The bytes; the relay's are the relay protocol's answer frame), for a relay and
// tests: the open, a client's chunk header or ask, and the relay's answer frame.
Object StoreOpenFrame(std::string_view op, const Object& body);
Object StoreChunkHeader(uint64_t chunk, std::span<const BlobHash> proof);
Object StoreChunkAsk(uint64_t chunk);
Object StoreAnswerFrame(long status, std::string_view code, const Object& body);

// A chunk put's two headers over HTTPS (STORE.md § Over HTTPS), for a relay and tests: `X-PP-Store-Open`, the put
// open's UTF-8 JSON in base64url without padding; `X-PP-Store-Proof`, the audit path's hashes in base64url without
// padding joined by `.` (empty for a blob of one chunk, and then not sent).
inline constexpr char kStoreOpenHeader[] = "X-PP-Store-Open";
inline constexpr char kStoreProofHeader[] = "X-PP-Store-Proof";
std::string StoreOpenHeaderValue(const Object& open);
std::string StoreProofHeaderValue(std::span<const BlobHash> proof);

} // namespace pp::core
