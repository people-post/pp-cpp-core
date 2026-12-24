#pragma once

#include "core/crypto/blob/BlobId.h"
#include "core/net/RelayAudience.h"
#include "core/net/RelayStore.h"
#include "core/net/RelayStoreTransfer.h"
#include "core/net/RelayTransport.h"

#include "common/Error.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core {

/**
 * How a store transfer's bytes are carried (STORE.md § The bytes on Amp, § Over HTTPS). RelayStoreTransfer runs the
 * put and the get — what is needed, at most 4 chunks in flight, every chunk checked against the id, progress and
 * cancel — and a carriage moves the messages: one transfer's channel on Amp, or its requests over HTTPS.
 */

/** Who signs a transfer's opens. */
struct StoreAccount {
  std::shared_ptr<IRelayAudience> audience;
  std::string account_id;
  RelayAuthSigner sign;
};

/** A put round's start: a refusal, the blob complete, or the chunks still missing (at most 64 ranges). */
struct StorePutRound {
  StoreOutcome outcome;
  bool complete = false;
  std::vector<StoreChunkRange> need;
};

/** One put chunk's answer: a refusal (it ends the put), or what the relay still needs. */
struct StorePutAnswer {
  StoreOutcome outcome;
  uint64_t chunk = 0;
  uint64_t need_count = 0;
  bool complete = false;
  /** The transfer was cancelled while this waited: nothing else is set. */
  bool cancelled = false;
};

/** A get's start: a refusal, or the relay's word for the blob's length. */
struct StoreGetOpening {
  StoreOutcome outcome;
  uint64_t byte_length = 0;
  uint64_t chunk_count = 0;
  /** The transfer was cancelled while this waited: nothing else is set. */
  bool cancelled = false;
};

/**
 * One asked chunk's answer: its proof (as written) and bytes, still to be checked; or a refusal — `blob_damaged` with
 * `chunk` (the others are still served), kBadChunk with `chunk` (this source dropped it: use another), or one that
 * ends the get.
 */
struct StoreGotChunk {
  StoreOutcome outcome;
  uint64_t chunk = 0;
  std::vector<std::string> proof;
  std::vector<uint8_t> bytes;
  /** The transfer was cancelled while this waited: nothing else is set. */
  bool cancelled = false;
};

/**
 * One put's carriage, round after round. Errors mean the carriage failed: the put ends and is tried again later.
 * Destroying a carriage ends what it has in flight at once.
 */
class IStorePutCarriage {
public:
  virtual ~IStorePutCarriage() = default;
  /** Ends the round before (if any) and starts the next: what the relay still needs. */
  virtual Roe<StorePutRound> Round() = 0;
  /** Sends chunk `chunk` with its audit path; its answer comes from Next. */
  virtual Roe<void> Send(uint64_t chunk, std::span<const BlobHash> proof, std::vector<uint8_t> bytes) = 0;
  /** The next answer to a chunk sent, in any order. */
  virtual Roe<StorePutAnswer> Next() = 0;
};

/** One get's carriage. */
class IStoreGetCarriage {
public:
  virtual ~IStoreGetCarriage() = default;
  virtual Roe<StoreGetOpening> Open() = 0;
  /** Asks for chunk `chunk`; its answer comes from Next. */
  virtual Roe<void> Ask(uint64_t chunk) = 0;
  /** The next answer to a chunk asked, in any order. */
  virtual Roe<StoreGotChunk> Next() = 0;
};

/** Makes one carriage per transfer, for one relay. Shared by copies of a RelayStoreTransfer; used from any thread. */
class StoreCarrier {
public:
  virtual ~StoreCarrier() = default;
  /** `held`: the account's `store-hold` answer for the blob, when the caller has it (null: none). */
  virtual std::unique_ptr<IStorePutCarriage> BeginPut(const BlobTree& tree, const StoreHoldAnswer* held,
                                                      int64_t timestamp, const StoreTransferControl& control) const = 0;
  virtual std::unique_ptr<IStoreGetCarriage> BeginGet(const BlobId& blob_id, bool signed_open, int64_t timestamp,
                                                      const StoreTransferControl& control) const = 0;
};

/** `/pp/relay-store/1.0.0` on channels `opener` opens (STORE.md § The bytes). */
std::shared_ptr<const StoreCarrier> MakeAmpStoreCarrier(std::shared_ptr<IStoreChannelOpener> opener,
                                                        StoreAccount account);
/** The store over HTTPS under `binding.base_url` (STORE.md § Over HTTPS). */
std::shared_ptr<const StoreCarrier> MakeHttpsStoreCarrier(StoreHttpsBinding binding, StoreAccount account);

/** A put or get open's body, signed for the relay (`put`, `get`) or the unsigned get (`signed_open` false). */
Roe<Object> StoreOpenBody(const StoreAccount& account, std::string_view op, const BlobId& blob_id, bool signed_open,
                          int64_t timestamp);

/**
 * A store call's answer over a transport: ok, a store refusal's outcome (a `404` with no store code: kStoreUnavailable,
 * kNotServed), or the error for one that is not the store's (`call` names it; the audience hears the codes it acts on).
 */
Roe<StoreOutcome> StoreOutcomeOfAnswer(IRelayAudience* audience, std::string_view call, const RelayAnswer& answer);

} // namespace pp::core
