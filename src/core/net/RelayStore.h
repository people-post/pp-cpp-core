#pragma once

#include "core/crypto/blob/BlobId.h"
#include "core/net/RelayAudience.h"
#include "core/net/RelayStoreSignPayload.h"
#include "core/net/RelayTransport.h"

#include "common/Error.h"
#include "common/Value.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The store's ops on `/pp/rpc/relay/1.0.0` (pp-specs contracts/relay/STORE.md § On the relay protocol), and over HTTPS
 * each a POST to its path (§ Over HTTPS: HttpRelayTransport).
 */
namespace relay_op {
inline constexpr std::string_view kStoreHold = "store-hold";
inline constexpr std::string_view kStoreRelease = "store-release";
inline constexpr std::string_view kStoreList = "store-list";
inline constexpr std::string_view kStoreReport = "store-report";
} // namespace relay_op

/** The store's refusal codes (STORE.md § Refusals), beside the relay protocol's own. */
inline constexpr char kStoreUnavailableCode[] = "store_unavailable";
inline constexpr char kBlobNotFoundCode[] = "blob_not_found";
inline constexpr char kBlobTooLargeCode[] = "blob_too_large";
inline constexpr char kQuotaExceededCode[] = "quota_exceeded";
inline constexpr char kPendingLimitCode[] = "pending_limit";
inline constexpr char kReadOnlyCode[] = "read_only";
inline constexpr char kNotOfferedCode[] = "not_offered";
inline constexpr char kBadChunkCode[] = "bad_chunk";
inline constexpr char kBlobDamagedCode[] = "blob_damaged";
inline constexpr char kReadLimitCode[] = "read_limit";
inline constexpr char kBlobWithheldCode[] = "blob_withheld";

/** A `store-list` page holds at most this many rows. */
inline constexpr uint64_t kStoreListMaxLimit = 500;
/** A `store-hold` answer's `need` lists at most this many ranges. */
inline constexpr size_t kStoreMaxNeedRanges = 64;

/** A hold's, or its blob's, state at the relay (STORE.md § The calls). */
enum class StoreState : uint8_t {
  kPending,
  kComplete,
  kDamaged,
  kWithheld,
};
std::string_view StoreStateName(StoreState state);
std::optional<StoreState> StoreStateOf(std::string_view name);
std::string_view StoreReadName(StoreRead read);
std::optional<StoreRead> StoreReadOf(std::string_view name);

/** Chunks [from, to). */
struct StoreChunkRange {
  uint64_t from = 0;
  uint64_t to = 0;
  bool operator==(const StoreChunkRange&) const = default;
};

/** `store-hold`'s answer. */
struct StoreHoldAnswer {
  StoreState state = StoreState::kPending;
  int64_t until = 0;
  StoreRead read = StoreRead::kAccounts;
  uint64_t chunk_count = 0;
  /** The chunks still missing, when pending: at most 64 ranges (more may be missing past them). */
  std::vector<StoreChunkRange> need;
  bool operator==(const StoreHoldAnswer&) const = default;
};

/** `store-list`'s `usage` (STORE.md § Limits): this account's use and the relay's limits. */
struct StoreUsage {
  uint64_t bytes_held = 0;
  uint64_t quota_bytes = 0;
  uint64_t holds = 0;
  uint64_t max_blob_bytes = 0;
  /** 0: no limit (and only then may a hold have no end). */
  uint64_t max_hold_s = 0;
  uint64_t max_pending = 0;
  uint64_t pending_s = 0;
  /** 0: no limit. */
  uint64_t read_bytes_per_day = 0;
  uint64_t read_bytes_today = 0;
  uint64_t grace_s = 0;
  /** `active` or `grace`. */
  std::string standing;
  /** When the grace period ends; 0 when not in grace. */
  int64_t grace_until = 0;
  bool anyone_allowed = false;
  /** When the relay stops, when its provider said so; 0 otherwise. */
  int64_t ends_at = 0;
  /** Whether the relay would move bytes on the link the call came on; when not, `why_not`. */
  bool serving = false;
  /** `relayed`, `full` or `off`; "" while serving. */
  std::string why_not;
  /** `direct`, `punch_only` or `unknown` (read as `punch_only`). */
  std::string reach;
  int64_t reach_checked_at = 0;
  bool operator==(const StoreUsage&) const = default;
};

/** One of the account's holds, a `store-list` row. */
struct StoreHoldRow {
  BlobId blob_id;
  uint64_t byte_length = 0;
  int64_t until = 0;
  StoreRead read = StoreRead::kAccounts;
  StoreState state = StoreState::kPending;
  /** For pending and damaged: how many chunks are missing. */
  std::optional<uint64_t> need_count;
  bool operator==(const StoreHoldRow&) const = default;
};

struct StoreListPage {
  std::vector<StoreHoldRow> holds;
  /** The `after` of the next page; "" when this is the last. */
  std::string next;
  StoreUsage usage;
  bool operator==(const StoreListPage&) const = default;
};

/** What the relay said, when it did not do what was asked: one per store refusal, and the protocol's it acts on. */
enum class StoreCode : uint8_t {
  kOk,
  /** `store_unavailable`: StoreOutcome::reason says why; only `relayed` is worth one more try on a new link. */
  kStoreUnavailable,
  kBlobNotFound,
  kBlobTooLarge,
  /** StoreOutcome::usage when the relay sent it. */
  kQuotaExceeded,
  kPendingLimit,
  kReadOnly,
  kNotOffered,
  /** StoreOutcome::need_count on a put. */
  kBadChunk,
  kBlobDamaged,
  /** StoreOutcome::retry_at. */
  kReadLimit,
  kBlobWithheld,
  /** The relay is older than the id or the call (`relay_upgrade_required`, `unsupported_sign_version`). */
  kRelayUpgradeRequired,
  /** `invalid_request`: a length that is not the blob's, a length of 0, a malformed call. */
  kInvalidRequest,
  /** This client's own: the relay's length for the blob is not the one expected, or past the caller's bound. */
  kWrongLength,
  /** This client's own: the id's scheme is newer than this code (BlobId::known false); nothing was asked. */
  kNewerId,
};

/** `store_unavailable`'s `body.reason`. */
enum class StoreUnavailableReason : uint8_t {
  kNone,
  /** The link runs through another node (the relay's word, or this client's own check before opening). */
  kRelayed,
  kFull,
  kDisk,
  kOff,
  /** A reason this code does not know. */
  kOther,
  /**
   * This client's own: the relay answered `404` with no store code, so it does not serve the store this way (STORE.md
   * § Over HTTPS: a relay without the HTTPS binding). Use its other binding, if it has one, or another source.
   */
  kNotServed,
};

struct StoreOutcome {
  StoreCode code = StoreCode::kOk;
  StoreUnavailableReason reason = StoreUnavailableReason::kNone;
  int64_t retry_at = 0;
  std::optional<uint64_t> need_count;
  std::optional<StoreUsage> usage;
  /** The chunk a per-chunk refusal names (bulk protocol). */
  std::optional<uint64_t> chunk;
  bool ok() const { return code == StoreCode::kOk; }
  bool operator==(const StoreOutcome&) const = default;
};

// The answers' JSON, both ways: the client reads them, a relay writes them (and tests and vectors).
Object StoreHoldAnswerToJson(const StoreHoldAnswer& answer);
Roe<StoreHoldAnswer> StoreHoldAnswerFromJson(const Object& json);
Object StoreUsageToJson(const StoreUsage& usage);
Roe<StoreUsage> StoreUsageFromJson(const Object& json);
Object StoreListPageToJson(const StoreListPage& page);
Roe<StoreListPage> StoreListPageFromJson(const Object& json);
/** `need` as `[[from, to], …]`, and back; nullopt for a range that is empty, reversed or out of order. */
Value StoreNeedToJson(const std::vector<StoreChunkRange>& need);
std::optional<std::vector<StoreChunkRange>> StoreNeedFromJson(const Array& json);
std::string_view StoreUnavailableReasonName(StoreUnavailableReason reason);

/**
 * A store refusal's outcome from its `code` and answer `body` (STORE.md § Refusals), the protocol's
 * `relay_upgrade_required` / `unsupported_sign_version` and `invalid_request` among them; nullopt for any other code.
 */
std::optional<StoreOutcome> StoreOutcomeOfRefusal(std::string_view code, const Object& body);

template <typename T>
struct StoreResult {
  StoreOutcome outcome;
  /** Set when outcome.ok(). */
  std::optional<T> answer;
};

/**
 * A relay's store calls over a transport to it: Amp's `/pp/rpc/relay/1.0.0`, or HTTPS (HttpRelayTransport, STORE.md
 * § Over HTTPS); the calls and their answers are the same on both. Signed for the audience (the relay's PeerId) by the
 * account key. Each store refusal comes back as an outcome, and so does a `404` with no store code
 * (kStoreUnavailable, kNotServed); no answer, an answer that does not read, or another refusal (NoteRelayRefusal's
 * typed ones first) is an error. Blocking: a worker thread.
 */
class RelayStoreClient {
public:
  RelayStoreClient(std::shared_ptr<IRelayTransport> transport, std::shared_ptr<IRelayAudience> audience,
                   std::string account_id, RelayAuthSigner sign);

  /** `store-hold`: make or change the account's hold on `blob_id` (`until` 0 for no end). */
  Roe<StoreResult<StoreHoldAnswer>> Hold(const BlobId& blob_id, uint64_t byte_length, int64_t until, StoreRead read,
                                         int64_t timestamp);
  /** `store-release`: end the hold (succeeds when there is none). */
  Roe<StoreOutcome> Release(const BlobId& blob_id, int64_t timestamp);
  /** `store-list`: a page of the account's holds after `after` ("" for the start), `limit` 1 to 500, and its usage. */
  Roe<StoreResult<StoreListPage>> List(const std::string& after, uint64_t limit, int64_t timestamp);
  /** `store-report` (unsigned): a blob anyone may read that should not be shown. The answer is always `{}`. */
  Roe<void> Report(const BlobId& blob_id, const std::string& reason);

private:
  /** The call's outcome, or the error for one that is not the store's. */
  Roe<StoreOutcome> OutcomeOf(std::string_view op, const RelayAnswer& answer);

  std::shared_ptr<IRelayTransport> transport_;
  std::shared_ptr<IRelayAudience> audience_;
  std::string account_id_;
  RelayAuthSigner sign_;
};

} // namespace pp::core
