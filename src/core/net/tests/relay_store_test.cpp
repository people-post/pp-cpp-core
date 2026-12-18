// The store, the client's side (pp-specs contracts/relay/STORE.md): the calls on the relay protocol with their answers
// and refusals, and the bytes protocol's put and get against a relay played here.

#include "core/net/RelayStore.h"
#include "core/net/RelayStoreSignPayload.h"
#include "core/net/RelayStoreTransfer.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "core/crypto/TypedBlob.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace pp::core {
namespace {

using test::kReceiptNowMs;
using test::World;

constexpr uint64_t kC = kBlobChunkBytes;
const std::string kPeer = "12D3KooWStoreRelayAudience";

std::vector<uint8_t> Pattern(const uint64_t length, const uint8_t salt = 0) {
  std::vector<uint8_t> out(length);
  for (uint64_t k = 0; k < length; ++k) {
    out[k] = static_cast<uint8_t>((k + salt) % 251);
  }
  return out;
}

std::vector<uint8_t> Bytes(const Object& object) {
  const std::string text = DumpJson(object);
  return {text.begin(), text.end()};
}

class ScriptedTransport : public IRelayTransport {
public:
  Roe<RelayAnswer> Call(const std::string_view op, const Object& body) override {
    ops.emplace_back(op);
    bodies.push_back(body);
    if (answers.empty()) {
      return Error("no answer scripted");
    }
    auto next = answers.front();
    answers.pop_front();
    return next;
  }
  std::vector<std::string> ops;
  std::vector<Object> bodies;
  std::deque<RelayAnswer> answers;
};

StoreUsage Usage() {
  return StoreUsage{.bytes_held = 3 * kC,
                    .quota_bytes = 100 * kC,
                    .holds = 2,
                    .max_blob_bytes = 50 * kC,
                    .max_hold_s = 0,
                    .max_pending = 8,
                    .pending_s = 3600,
                    .read_bytes_per_day = 0,
                    .read_bytes_today = 5,
                    .grace_s = 604800,
                    .standing = "active",
                    .anyone_allowed = false,
                    .serving = true,
                    .reach = "direct",
                    .reach_checked_at = kReceiptNowMs};
}

struct CallFixture {
  std::shared_ptr<ScriptedTransport> transport = std::make_shared<ScriptedTransport>();
  std::shared_ptr<FixedRelayAudience> audience = std::make_shared<FixedRelayAudience>(kPeer);
  RelayStoreClient client{transport, audience, World().account.account_id, World().account.Signer()};
  void Answer(const long status, const std::string& body) { transport->answers.push_back({status, body}); }
};

TEST(RelayStoreTest, TheHoldIsSignedForTheRelayAndItsAnswerReads) {
  CallFixture f;
  const BlobId id = BlobId::Of(Pattern(3 * kC));
  const StoreHoldAnswer pending{.state = StoreState::kPending,
                                .until = kReceiptNowMs + 1000,
                                .read = StoreRead::kAccounts,
                                .chunk_count = 3,
                                .need = {{0, 1}, {2, 3}}};
  f.Answer(200, DumpJson(StoreHoldAnswerToJson(pending)));
  const auto result = f.client.Hold(id, 3 * kC, kReceiptNowMs + 1000, StoreRead::kAccounts, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  ASSERT_TRUE(result->outcome.ok());
  EXPECT_EQ(*result->answer, pending);

  EXPECT_EQ(f.transport->ops.at(0), "store-hold");
  const Object& body = f.transport->bodies.at(0);
  EXPECT_EQ(body.getString("blob_id"), id.ToString());
  EXPECT_EQ(body.getIf<int64_t>("byte_length"), static_cast<int64_t>(3 * kC));
  EXPECT_EQ(body.getString("read"), "accounts");
  EXPECT_EQ(body.getString("audience"), kPeer);
  const ByteVector bytes = BuildStoreHoldSignBytes(kPeer, World().account.account_id, id, 3 * kC, kReceiptNowMs + 1000,
                                                   StoreRead::kAccounts, kReceiptNowMs);
  const TypedRead key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, World().account.typed_key_b64, "key");
  const TypedRead signature =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, body.getString("signature").value_or(""), "signature");
  EXPECT_TRUE(VerifyTyped(key, bytes, signature));
}

TEST(RelayStoreTest, TheStoreRefusalsComeBackAsOutcomes) {
  CallFixture f;
  const BlobId id = BlobId::Of(Pattern(10));
  Object usage_body;
  usage_body.set("error", "x");
  usage_body.set("code", kQuotaExceededCode);
  usage_body.set("usage", StoreUsageToJson(Usage()));
  f.Answer(413, DumpJson(usage_body));
  f.Answer(503, R"({"error":"x","code":"store_unavailable","reason":"relayed"})");
  f.Answer(503, R"({"error":"x","code":"store_unavailable","reason":"melted"})");
  f.Answer(429, R"({"error":"x","code":"read_limit","retry_at":1234})");
  f.Answer(400, R"({"error":"x","code":"relay_upgrade_required"})");
  f.Answer(500, R"({"error":"x","code":"internal"})");
  const auto hold = [&] { return f.client.Hold(id, 10, 0, StoreRead::kAccounts, kReceiptNowMs); };
  const auto quota = hold();
  EXPECT_EQ(quota->outcome.code, StoreCode::kQuotaExceeded);
  EXPECT_EQ(quota->outcome.usage, Usage());
  const auto relayed = hold();
  EXPECT_EQ(relayed->outcome.code, StoreCode::kStoreUnavailable);
  EXPECT_EQ(relayed->outcome.reason, StoreUnavailableReason::kRelayed);
  EXPECT_EQ(hold()->outcome.reason, StoreUnavailableReason::kOther);
  const auto limit = hold();
  EXPECT_EQ(limit->outcome.code, StoreCode::kReadLimit);
  EXPECT_EQ(limit->outcome.retry_at, 1234);
  EXPECT_EQ(hold()->outcome.code, StoreCode::kRelayUpgradeRequired);
  EXPECT_FALSE(hold()) << "a refusal that is not the store's";

  auto raw = id.raw();
  raw[0] = 9;
  EXPECT_EQ(f.client.Hold(*BlobId::FromRaw(raw), 10, 0, StoreRead::kAccounts, kReceiptNowMs)->outcome.code,
            StoreCode::kNewerId);
  EXPECT_EQ(f.transport->ops.size(), 6u) << "nothing asked for a newer id";
}

TEST(RelayStoreTest, TheListReadsItsRowsAndUsage) {
  CallFixture f;
  StoreListPage page{.holds = {{.blob_id = BlobId::Of(Pattern(1)),
                                .byte_length = 1,
                                .until = 0,
                                .read = StoreRead::kAnyone,
                                .state = StoreState::kComplete},
                               {.blob_id = BlobId::Of(Pattern(2 * kC)),
                                .byte_length = 2 * kC,
                                .until = kReceiptNowMs,
                                .read = StoreRead::kAccounts,
                                .state = StoreState::kDamaged,
                                .need_count = 1}},
                     .next = "blob:next",
                     .usage = Usage()};
  page.usage.standing = "grace";
  page.usage.grace_until = kReceiptNowMs + 5;
  page.usage.ends_at = kReceiptNowMs + 9;
  page.usage.serving = false;
  page.usage.why_not = "relayed";
  f.Answer(200, DumpJson(StoreListPageToJson(page)));
  const auto result = f.client.List("", 500, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(*result->answer, page);
  EXPECT_EQ(f.transport->ops.at(0), "store-list");
  EXPECT_FALSE(f.client.List("", 501, kReceiptNowMs));
  EXPECT_FALSE(f.client.List("", 0, kReceiptNowMs));

  f.Answer(200, "{}");
  EXPECT_TRUE(f.client.Release(page.holds[0].blob_id, kReceiptNowMs)->ok());
  f.Answer(200, "{}");
  EXPECT_TRUE(f.client.Report(page.holds[0].blob_id, "spam"));
  EXPECT_EQ(f.transport->bodies.back().getString("reason"), "spam");
  EXPECT_FALSE(f.transport->bodies.back().contains("signature")) << "the report is unsigned";
}

TEST(RelayStoreTest, NeedRangesReadOnlyInOrder) {
  const auto read = [](const std::string& json) {
    const auto root = TryParseObject(R"({"need":)" + json + "}");
    return StoreNeedFromJson(*root->getArray("need"));
  };
  EXPECT_EQ(read("[[0,2],[5,6]]"), (std::vector<StoreChunkRange>{{0, 2}, {5, 6}}));
  EXPECT_FALSE(read("[[2,2]]"));
  EXPECT_FALSE(read("[[3,1]]"));
  EXPECT_FALSE(read("[[4,6],[0,2]]"));
  EXPECT_FALSE(read("[[0,2,3]]"));
  EXPECT_FALSE(read("[[-1,2]]"));
}

// A relay with the store, played here: it keeps one blob's chunks and answers the bytes protocol as STORE.md says.
struct FakeRelay {
  std::vector<uint8_t> blob;
  BlobTree tree = BlobIdBuilder().Finish();
  std::vector<bool> has;
  std::set<uint64_t> damaged;
  /** Chunks served with a byte changed. */
  std::set<uint64_t> tamper;
  /** At most this many ranges in a put open's `need`. */
  size_t max_ranges = 64;
  bool relayed = false;
  std::optional<std::pair<long, std::string>> refuse_open;
  int opens = 0;
  std::vector<Object> open_bodies;
  uint64_t written = 0;

  explicit FakeRelay(std::vector<uint8_t> bytes) : blob(std::move(bytes)) {
    tree = BlobIdBuilder().Update(blob).Finish();
    has.assign(tree.chunk_count(), false);
  }
  void HasAll() { has.assign(tree.chunk_count(), true); }
  uint64_t Missing() const {
    uint64_t n = 0;
    for (const bool b : has) {
      n += b ? 0 : 1;
    }
    return n;
  }
  std::vector<StoreChunkRange> Need() const {
    std::vector<StoreChunkRange> need;
    for (uint64_t k = 0; k < has.size(); ++k) {
      if (has[k]) {
        continue;
      }
      if (!need.empty() && need.back().to == k) {
        need.back().to = k + 1;
      } else if (need.size() < max_ranges) {
        need.push_back({k, k + 1});
      } else {
        break;
      }
    }
    return need;
  }
};

class FakeChannel : public IStoreChannel {
public:
  explicit FakeChannel(FakeRelay& relay) : relay_(relay) {}
  Roe<void> Send(const std::span<const uint8_t> message) override {
    if (closed_) {
      return Error("closed");
    }
    if (pending_chunk_) {
      const uint64_t k = *pending_chunk_;
      pending_chunk_.reset();
      const auto proof = ReadBlobProof(pending_proof_).value_or(std::vector<BlobHash>{});
      if (CheckBlobChunk(relay_.tree.id(), relay_.tree.byte_length(), k, message, proof) != BlobChunkCheck::kOk) {
        Object body;
        body.set("chunk", static_cast<int64_t>(k));
        body.set("need_count", static_cast<int64_t>(relay_.Missing()));
        out_.push_back(Bytes(StoreAnswerFrame(400, kBadChunkCode, body)));
        return {};
      }
      if (!relay_.has[k]) {
        relay_.has[k] = true;
        ++relay_.written;
      }
      Object body;
      body.set("chunk", static_cast<int64_t>(k));
      body.set("need_count", static_cast<int64_t>(relay_.Missing()));
      if (relay_.Missing() == 0) {
        body.set("state", "complete");
      }
      out_.push_back(Bytes(StoreAnswerFrame(200, "", body)));
      return {};
    }
    const auto json = TryParseObject(std::string(message.begin(), message.end()));
    if (!json) {
      return Error("not json");
    }
    if (!op_) {
      return Open(*json);
    }
    const auto chunk = json->getNonNegInt("chunk");
    if (*op_ == "put") {
      pending_chunk_ = chunk;
      pending_proof_.clear();
      for (const Value& v : json->getArray("proof")->elements) {
        pending_proof_.push_back(std::get<std::string>(v));
      }
      return {};
    }
    Object body;
    body.set("chunk", static_cast<int64_t>(*chunk));
    if (*chunk >= relay_.tree.chunk_count()) {
      out_.push_back(Bytes(StoreAnswerFrame(400, kBadChunkCode, body)));
      return {};
    }
    if (relay_.damaged.contains(*chunk)) {
      out_.push_back(Bytes(StoreAnswerFrame(409, kBlobDamagedCode, body)));
      return {};
    }
    std::vector<Value> proof;
    for (std::string& text : BlobProofText(relay_.tree.ProofOf(*chunk))) {
      proof.emplace_back(std::move(text));
    }
    body.set("proof", Object::array(std::move(proof)));
    out_.push_back(Bytes(StoreAnswerFrame(200, "", body)));
    const uint64_t from = *chunk * kC;
    std::vector<uint8_t> bytes(
        relay_.blob.begin() + static_cast<std::ptrdiff_t>(from),
        relay_.blob.begin() + static_cast<std::ptrdiff_t>(from + BlobChunkSize(relay_.blob.size(), *chunk)));
    if (relay_.tamper.contains(*chunk)) {
      bytes[0] ^= 1;
    }
    out_.push_back(std::move(bytes));
    return {};
  }
  Roe<std::vector<uint8_t>> Receive(std::chrono::milliseconds) override {
    if (out_.empty()) {
      return Error("timed out");
    }
    auto next = std::move(out_.front());
    out_.pop_front();
    return next;
  }
  void Close() override { closed_ = true; }

private:
  Roe<void> Open(const Object& frame) {
    op_ = frame.getString("op").value_or("");
    const Object* body = frame.getObject("body");
    relay_.open_bodies.push_back(*body);
    if (relay_.refuse_open) {
      Object refused;
      refused.set("reason", "full");
      refused.set("retry_at", int64_t{77});
      out_.push_back(Bytes(StoreAnswerFrame(relay_.refuse_open->first, relay_.refuse_open->second, refused)));
      return {};
    }
    Object answer;
    if (*op_ == "put" && relay_.Missing() == 0) {
      answer.set("state", "complete");
    } else {
      answer.set("byte_length", static_cast<int64_t>(relay_.tree.byte_length()));
      answer.set("chunk_count", static_cast<int64_t>(relay_.tree.chunk_count()));
      if (*op_ == "put") {
        answer.set("need", StoreNeedToJson(relay_.Need()));
      }
    }
    out_.push_back(Bytes(StoreAnswerFrame(200, "", answer)));
    return {};
  }

  FakeRelay& relay_;
  std::optional<std::string> op_;
  std::optional<uint64_t> pending_chunk_;
  std::vector<std::string> pending_proof_;
  std::deque<std::vector<uint8_t>> out_;
  bool closed_ = false;
};

class FakeOpener : public IStoreChannelOpener {
public:
  explicit FakeOpener(FakeRelay& relay) : relay_(relay) {}
  Roe<StoreChannelOpened> Open() override {
    ++relay_.opens;
    if (relay_.relayed) {
      return StoreChannelOpened{.relayed = true};
    }
    return StoreChannelOpened{.channel = std::make_unique<FakeChannel>(relay_)};
  }

private:
  FakeRelay& relay_;
};

class MemorySource : public IStoreChunkSource {
public:
  explicit MemorySource(const std::vector<uint8_t>& bytes) : bytes_(bytes) {}
  Roe<std::vector<uint8_t>> ReadChunk(const uint64_t index, const uint64_t size) override {
    ++reads;
    const auto from = bytes_.begin() + static_cast<std::ptrdiff_t>(index * kC);
    return std::vector<uint8_t>(from, from + static_cast<std::ptrdiff_t>(size));
  }
  int reads = 0;

private:
  const std::vector<uint8_t>& bytes_;
};

class MemorySink : public IStoreChunkSink {
public:
  Roe<void> Prepare(const uint64_t byte_length) override {
    prepared = byte_length;
    bytes.resize(static_cast<size_t>(byte_length));
    return {};
  }
  Roe<void> WriteChunk(const uint64_t index, const std::span<const uint8_t> chunk) override {
    std::copy(chunk.begin(), chunk.end(), bytes.begin() + static_cast<std::ptrdiff_t>(index * kC));
    return {};
  }
  std::optional<uint64_t> prepared;
  std::vector<uint8_t> bytes;
};

struct TransferFixture {
  explicit TransferFixture(std::vector<uint8_t> bytes) : relay(std::move(bytes)) {}
  FakeRelay relay;
  std::shared_ptr<FixedRelayAudience> audience = std::make_shared<FixedRelayAudience>(kPeer);
  RelayStoreTransfer transfer{std::make_shared<FakeOpener>(relay), audience, World().account.account_id,
                              World().account.Signer()};
};

TEST(RelayStoreTransferTest, APutSendsWhatTheRelayNeedsAndCompletesIt) {
  TransferFixture f(Pattern(5 * kC + 7));
  f.relay.has[1] = true;
  f.relay.has[4] = true;
  MemorySource source(f.relay.blob);
  std::vector<std::pair<uint64_t, uint64_t>> progress;
  const auto result =
      f.transfer.Put(f.relay.tree, source, kReceiptNowMs,
                     {.progress = [&](uint64_t done, uint64_t total) { progress.emplace_back(done, total); }});
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_TRUE(result->outcome.ok());
  EXPECT_TRUE(result->complete);
  EXPECT_EQ(source.reads, 4) << "the chunks it had were not sent";
  EXPECT_EQ(f.relay.written, 4u);
  EXPECT_EQ(progress.back(), (std::pair<uint64_t, uint64_t>{4, 4}));

  const Object& open = f.relay.open_bodies.at(0);
  EXPECT_EQ(open.getString("blob_id"), f.relay.tree.id().ToString());
  const ByteVector bytes = BuildStorePutSignBytes(kPeer, World().account.account_id, f.relay.tree.id(), kReceiptNowMs);
  const TypedRead key =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignaturePublicKey, World().account.typed_key_b64, "key");
  const TypedRead signature =
      ReadTypedBlobB64(pp::crypto::BlobKind::kSignature, open.getString("signature").value_or(""), "signature");
  EXPECT_TRUE(VerifyTyped(key, bytes, signature));

  const auto again = f.transfer.Put(f.relay.tree, source, kReceiptNowMs);
  EXPECT_TRUE(again->complete) << "nothing missing: the open says complete";
  EXPECT_EQ(source.reads, 4);
}

TEST(RelayStoreTransferTest, APutOpensAgainWhileChunksPastTheListedRangesAreMissing) {
  TransferFixture f(Pattern(9 * kC));
  f.relay.max_ranges = 2;
  for (const uint64_t k : {1u, 3u, 5u, 7u}) {
    f.relay.has[k] = true; // five gaps of one: two ranges per open
  }
  MemorySource source(f.relay.blob);
  const auto result = f.transfer.Put(f.relay.tree, source, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_TRUE(result->complete);
  EXPECT_EQ(f.relay.opens, 3);
  EXPECT_EQ(source.reads, 5);
}

TEST(RelayStoreTransferTest, APutOfBytesThatAreNotTheBlobsEndsWithBadChunk) {
  TransferFixture f(Pattern(2 * kC));
  std::vector<uint8_t> changed = f.relay.blob;
  changed[kC + 3] ^= 1;
  MemorySource source(changed);
  const auto result = f.transfer.Put(f.relay.tree, source, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk);
  EXPECT_EQ(result->outcome.chunk, 1u);
  EXPECT_FALSE(result->complete);
}

TEST(RelayStoreTransferTest, NothingOpensOnARelayedLink) {
  TransferFixture f(Pattern(10));
  f.relay.relayed = true;
  MemorySource source(f.relay.blob);
  const auto put = f.transfer.Put(f.relay.tree, source, kReceiptNowMs);
  EXPECT_EQ(put->outcome.code, StoreCode::kStoreUnavailable);
  EXPECT_EQ(put->outcome.reason, StoreUnavailableReason::kRelayed);
  MemorySink sink;
  const auto get = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  EXPECT_EQ(get->outcome.reason, StoreUnavailableReason::kRelayed);
  EXPECT_FALSE(sink.prepared);
}

TEST(RelayStoreTransferTest, AGetChecksEveryChunkAndResumesFromWhatItHas) {
  TransferFixture f(Pattern(5 * kC + 7));
  f.relay.HasAll();
  MemorySink sink;
  StoreGetOptions options{.expected_length = 5 * kC + 7};
  options.have.assign(6, false);
  options.have[2] = true;
  const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs, options);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_TRUE(result->outcome.ok());
  EXPECT_TRUE(result->complete());
  EXPECT_EQ(sink.prepared, 5 * kC + 7);
  for (const uint64_t k : {0u, 1u, 3u, 4u, 5u}) {
    EXPECT_TRUE(
        std::equal(sink.bytes.begin() + static_cast<std::ptrdiff_t>(k * kC),
                   sink.bytes.begin() + static_cast<std::ptrdiff_t>(k * kC + BlobChunkSize(sink.bytes.size(), k)),
                   f.relay.blob.begin() + static_cast<std::ptrdiff_t>(k * kC)))
        << k;
  }
  EXPECT_TRUE(std::all_of(sink.bytes.begin() + static_cast<std::ptrdiff_t>(2 * kC),
                          sink.bytes.begin() + static_cast<std::ptrdiff_t>(3 * kC), [](uint8_t b) { return b == 0; }))
      << "the chunk it had was not asked for";

  MemorySink anyone;
  ASSERT_TRUE(f.transfer.Get(f.relay.tree.id(), anyone, false, kReceiptNowMs)->complete());
  EXPECT_FALSE(f.relay.open_bodies.back().contains("signature")) << "the unsigned open";
}

TEST(RelayStoreTransferTest, AGetRefusesALengthItWasNotToldBeforeTakingSpace) {
  TransferFixture f(Pattern(3 * kC));
  f.relay.HasAll();
  MemorySink sink;
  const auto told = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs, {.expected_length = 3 * kC - 1});
  EXPECT_EQ(told->outcome.code, StoreCode::kWrongLength);
  EXPECT_EQ(told->byte_length, 3 * kC);
  const auto bound = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs, {.max_length = 2 * kC});
  EXPECT_EQ(bound->outcome.code, StoreCode::kWrongLength);
  EXPECT_FALSE(sink.prepared);
}

TEST(RelayStoreTransferTest, AChunkThatFailsTheCheckEndsTheGet) {
  TransferFixture f(Pattern(5 * kC));
  f.relay.HasAll();
  f.relay.tamper = {3};
  MemorySink sink;
  const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk);
  EXPECT_EQ(result->outcome.chunk, 3u);
  EXPECT_FALSE(result->have[3]);
  EXPECT_FALSE(result->complete());
}

TEST(RelayStoreTransferTest, ADamagedChunkIsSkippedAndTheOthersFetched) {
  TransferFixture f(Pattern(5 * kC));
  f.relay.HasAll();
  f.relay.damaged = {1};
  MemorySink sink;
  const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome.code, StoreCode::kBlobDamaged);
  EXPECT_EQ(result->outcome.chunk, 1u);
  EXPECT_EQ(result->have, (std::vector<bool>{true, false, true, true, true}));
}

TEST(RelayStoreTransferTest, ARefusedOpenIsItsOutcome) {
  TransferFixture f(Pattern(10));
  f.relay.refuse_open = std::pair<long, std::string>{429, kReadLimitCode};
  MemorySink sink;
  const auto limit = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  EXPECT_EQ(limit->outcome.code, StoreCode::kReadLimit);
  EXPECT_EQ(limit->outcome.retry_at, 77);
  f.relay.refuse_open = std::pair<long, std::string>{404, kBlobNotFoundCode};
  EXPECT_EQ(f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs)->outcome.code, StoreCode::kBlobNotFound);
  f.relay.refuse_open = std::pair<long, std::string>{503, kStoreUnavailableCode};
  const auto full = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  EXPECT_EQ(full->outcome.reason, StoreUnavailableReason::kFull);
  f.relay.refuse_open = std::pair<long, std::string>{451, kBlobWithheldCode};
  EXPECT_EQ(f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs)->outcome.code, StoreCode::kBlobWithheld);
}

TEST(RelayStoreTransferTest, CancelStopsAtTheNextMessage) {
  TransferFixture f(Pattern(5 * kC));
  f.relay.HasAll();
  MemorySink sink;
  int fetched = 0;
  const auto result =
      f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs, {},
                     {.progress = [&](uint64_t, uint64_t) { ++fetched; }, .cancelled = [&] { return fetched >= 2; }});
  ASSERT_TRUE(result);
  EXPECT_TRUE(result->cancelled);
  EXPECT_EQ(std::count(result->have.begin(), result->have.end(), true), 2);
}

TEST(RelayStoreTransferTest, FilesGoInAndOut) {
  const std::filesystem::path dir = std::filesystem::temp_directory_path() / "pp_core_relay_store_test";
  std::filesystem::create_directories(dir);
  const std::vector<uint8_t> bytes = Pattern(2 * kC + 9, 7);
  {
    std::ofstream out(dir / "in.bin", std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  const auto tree = BlobTreeOfFile(dir / "in.bin");
  ASSERT_TRUE(tree);
  EXPECT_EQ(tree->id(), BlobId::Of(bytes));

  TransferFixture f(bytes);
  FileChunkSource source(dir / "in.bin");
  ASSERT_TRUE(f.transfer.Put(*tree, source, kReceiptNowMs)->complete);

  std::filesystem::remove(dir / "out.bin");
  FileChunkSink sink(dir / "out.bin");
  ASSERT_TRUE(f.transfer.Get(tree->id(), sink, true, kReceiptNowMs)->complete());
  EXPECT_EQ(BlobTreeOfFile(dir / "out.bin")->id(), tree->id());
  std::filesystem::remove_all(dir);
}

} // namespace
} // namespace pp::core
