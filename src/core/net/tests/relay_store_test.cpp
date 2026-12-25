// The store, the client's side (pp-specs contracts/relay/STORE.md): the calls on the relay protocol with their answers
// and refusals, and the bytes' put and get against a relay played here, on Amp and over HTTPS (§ Over HTTPS).

#include "core/net/HttpClient.h"
#include "core/net/HttpRelayTransport.h"
#include "core/net/RelayStore.h"
#include "core/net/RelayStoreSignPayload.h"
#include "core/net/RelayStoreTransfer.h"
#include "core/sockets/testing/ScriptedHttpServer.h"
#include "core/tls/RelayClientHeader.h"

#include "core/net/certificate/tests/ReceiptTestKeys.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/TypedBlob.h"

#include "common/ValueJson.h"

#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <ostream>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#if defined(__linux__)
#include <cstring>
#include <dlfcn.h>
#include <netdb.h>

namespace {
constexpr const char* kSlowName = "slow-name.invalid";
}

/** The system's lookup, except that kSlowName takes five seconds and then is not found. */
extern "C" int getaddrinfo(const char* node, const char* service, const addrinfo* hints, addrinfo** found) {
  using Lookup = int (*)(const char*, const char*, const addrinfo*, addrinfo**);
  static const auto system_lookup = reinterpret_cast<Lookup>(dlsym(RTLD_NEXT, "getaddrinfo"));
  if (node != nullptr && std::strcmp(node, kSlowName) == 0) {
    std::this_thread::sleep_for(std::chrono::seconds(5));
    return EAI_NONAME;
  }
  return system_lookup(node, service, hints, found);
}
#endif

namespace pp::core {
namespace {

using test::kReceiptNowMs;
using test::ScriptedHttpServer;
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
  // Over HTTPS only.
  /** The holds asked again (each a round's start after the first). */
  std::vector<Object> hold_bodies;
  /** Requests answered 401 before the relay takes an open (a relay that no longer takes it). */
  int refuse_401 = 0;
  /** Every path answers 404 with no store code: a relay without the HTTPS binding. */
  bool not_served = false;
  uint64_t url_ttl_s = 60;
  /** The page a chunk URL's refusal carries. */
  std::string refusal_page;
  /** How a chunk's URL read goes, when not plainly: refused, expired (the clock jumps first), redirected, longer. */
  enum class ReadFault { kRefused, kExpired, kExpiredOnce, kRedirect, kLonger };
  std::map<uint64_t, ReadFault> read_faults;
  /** A chunk's URL as given; empty: the relay's own. */
  std::map<uint64_t, std::string> urls;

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
  StoreHoldAnswer HoldAnswer(const int64_t until = 0, const StoreRead read = StoreRead::kAccounts) const {
    return StoreHoldAnswer{.state = Missing() == 0 ? StoreState::kComplete : StoreState::kPending,
                           .until = until,
                           .read = read,
                           .chunk_count = tree.chunk_count(),
                           .need = Missing() == 0 ? std::vector<StoreChunkRange>{} : Need()};
  }
  std::vector<uint8_t> Chunk(const uint64_t k) const {
    const uint64_t from = k * kC;
    std::vector<uint8_t> bytes(blob.begin() + static_cast<std::ptrdiff_t>(from),
                               blob.begin() + static_cast<std::ptrdiff_t>(from + BlobChunkSize(blob.size(), k)));
    if (tamper.contains(k)) {
      bytes[0] ^= 1;
    }
    return bytes;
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
    out_.push_back(relay_.Chunk(*chunk));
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

std::string HeaderOf(const std::string& head, const std::string& name) {
  const std::string needle = "\r\n" + name + ": ";
  const auto at = head.find(needle);
  if (at == std::string::npos) {
    return {};
  }
  const auto start = at + needle.size();
  return head.substr(start, head.find("\r\n", start) - start);
}

ScriptedHttpServer::Reply Json(const long status, const Object& body) {
  return {
      .status = static_cast<int>(status), .headers = {{"Content-Type", "application/json"}}, .body = DumpJson(body)};
}

ScriptedHttpServer::Reply Refusal(const long status, const std::string& code, Object extras = {}) {
  extras.set("error", "refused");
  extras.set("code", code);
  return Json(status, extras);
}

/** The same relay over HTTPS (STORE.md § Over HTTPS), on a loopback server: the chunk URLs are its own. */
class HttpsFakeRelay {
public:
  HttpsFakeRelay(FakeRelay& relay, ScriptedHttpServer& server, std::atomic<int64_t>& clock)
      : relay_(relay), server_(server), clock_(clock) {
    server_.SetHandler([this](const ScriptedHttpServer::Request& request) {
      std::lock_guard lock(mutex_);
      return Answer(request);
    });
  }
  /** The server stops first: a request a cancelled transfer left on it is answered while this relay is still here. */
  ~HttpsFakeRelay() { server_.Stop(); }
  HttpsFakeRelay(const HttpsFakeRelay&) = delete;
  HttpsFakeRelay& operator=(const HttpsFakeRelay&) = delete;
  /** The put opens the relay took, from their headers, and each put's proof header ("-" when absent). */
  std::vector<Object> put_opens;
  std::vector<std::string> put_proofs;
  /** The chunk URLs read. */
  std::vector<std::string> reads;
  std::vector<std::string> read_heads;

private:
  ScriptedHttpServer::Reply Answer(const ScriptedHttpServer::Request& request) {
    const std::string path = request.target.substr(0, request.target.find('?'));
    if (relay_.not_served) {
      return {.status = 404, .headers = {}, .body = "not here"};
    }
    if (request.method == "GET" && path.starts_with("/c/")) {
      return Read(request, std::stoull(path.substr(3)));
    }
    if (relay_.refuse_401 > 0) {
      --relay_.refuse_401;
      return Refusal(401, "invalid_signature");
    }
    if (request.method == "POST" && path == "/v1/store/hold") {
      relay_.hold_bodies.push_back(*TryParseObject(request.body));
      ++relay_.opens;
      const Object& body = relay_.hold_bodies.back();
      const StoreRead read = body.getString("read") == "anyone" ? StoreRead::kAnyone : StoreRead::kAccounts;
      return Json(200, StoreHoldAnswerToJson(relay_.HoldAnswer(body.getIf<int64_t>("until").value_or(0), read)));
    }
    const std::string blobs = "/v1/store/blobs/";
    if (request.method == "PUT" && path.starts_with(blobs)) {
      return Put(request, path.substr(blobs.size()));
    }
    if (request.method == "POST" && path == "/v1/store/get") {
      return Get(*TryParseObject(request.body));
    }
    return {.status = 404, .headers = {}, .body = ""};
  }

  ScriptedHttpServer::Reply Put(const ScriptedHttpServer::Request& request, const std::string& rest) {
    const auto at = rest.find("/chunks/");
    const std::string blob_id = rest.substr(0, at);
    const uint64_t k = std::stoull(rest.substr(at + 8));
    const auto open_json = Base64UrlDecode(HeaderOf(request.head, "X-PP-Store-Open"));
    if (!open_json) {
      return Refusal(400, "invalid_request");
    }
    const auto open = TryParseObject(std::string(open_json->begin(), open_json->end()));
    if (!open || open->getString("blob_id") != blob_id) {
      return Refusal(400, "invalid_request");
    }
    put_opens.push_back(*open);
    relay_.open_bodies.push_back(*open);
    const std::string proof_text = HeaderOf(request.head, "X-PP-Store-Proof");
    put_proofs.push_back(request.head.find("X-PP-Store-Proof") == std::string::npos ? "-" : proof_text);
    if (relay_.refuse_open) {
      Object extras;
      extras.set("reason", "full");
      extras.set("retry_at", int64_t{77});
      return Refusal(relay_.refuse_open->first, relay_.refuse_open->second, extras);
    }
    std::vector<std::string> proof;
    for (size_t from = 0; !proof_text.empty() && from <= proof_text.size();) {
      const auto dot = std::min(proof_text.find('.', from), proof_text.size());
      proof.push_back(proof_text.substr(from, dot - from));
      from = dot + 1;
    }
    const std::vector<uint8_t> bytes(request.body.begin(), request.body.end());
    const auto path = ReadBlobProof(proof).value_or(std::vector<BlobHash>{});
    if (CheckBlobChunk(relay_.tree.id(), relay_.tree.byte_length(), k, bytes, path) != BlobChunkCheck::kOk) {
      Object extras;
      extras.set("need_count", static_cast<int64_t>(relay_.Missing()));
      return Refusal(400, kBadChunkCode, extras);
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
    return Json(200, body);
  }

  ScriptedHttpServer::Reply Get(Object request) {
    const Array* asked = request.getArray("chunks");
    std::vector<uint64_t> chunks;
    for (const Value& v : asked != nullptr ? asked->elements : std::vector<Value>{}) {
      chunks.push_back(static_cast<uint64_t>(std::get<int64_t>(v)));
    }
    request.erase("chunks");
    if (chunks.empty()) {
      relay_.open_bodies.push_back(request);
      ++relay_.opens;
    }
    if (relay_.refuse_open) {
      Object extras;
      extras.set("reason", "full");
      extras.set("retry_at", int64_t{77});
      return Refusal(relay_.refuse_open->first, relay_.refuse_open->second, extras);
    }
    Object body;
    body.set("byte_length", static_cast<int64_t>(relay_.tree.byte_length()));
    body.set("chunk_count", static_cast<int64_t>(relay_.tree.chunk_count()));
    body.set("url_ttl_s", static_cast<int64_t>(relay_.url_ttl_s));
    std::vector<Value> listed;
    for (const uint64_t k : chunks) {
      if (k >= relay_.tree.chunk_count()) {
        return Refusal(400, kBadChunkCode);
      }
      Object entry;
      entry.set("chunk", static_cast<int64_t>(k));
      if (relay_.damaged.contains(k)) {
        entry.set("code", kBlobDamagedCode);
      } else {
        std::vector<Value> proof;
        for (std::string& text : BlobProofText(relay_.tree.ProofOf(k))) {
          proof.emplace_back(std::move(text));
        }
        entry.set("proof", Object::array(std::move(proof)));
        const auto given = relay_.urls.find(k);
        entry.set("url",
                  given != relay_.urls.end() ? given->second : server_.Origin() + "/c/" + std::to_string(k) + "?t=tok");
      }
      listed.emplace_back(std::make_shared<Object>(std::move(entry)));
    }
    body.set("chunks", Object::array(std::move(listed)));
    return Json(200, body);
  }

  ScriptedHttpServer::Reply Read(const ScriptedHttpServer::Request& request, const uint64_t k) {
    reads.push_back(request.target);
    read_heads.push_back(request.head);
    const auto fault = relay_.read_faults.find(k);
    if (fault == relay_.read_faults.end()) {
      const auto bytes = relay_.Chunk(k);
      return {.status = 200, .headers = {}, .body = std::string(bytes.begin(), bytes.end())};
    }
    switch (fault->second) {
      case FakeRelay::ReadFault::kRefused:
        return {.status = 403, .headers = {}, .body = relay_.refusal_page};
      case FakeRelay::ReadFault::kExpiredOnce:
        relay_.read_faults.erase(fault);
        [[fallthrough]];
      case FakeRelay::ReadFault::kExpired:
        clock_ += static_cast<int64_t>(relay_.url_ttl_s) * 1000 - 4000; // into its last 5 s
        return {.status = 403, .headers = {}, .body = relay_.refusal_page};
      case FakeRelay::ReadFault::kRedirect:
        return {.status = 302, .headers = {{"Location", server_.Origin() + "/c/0"}}, .body = ""};
      case FakeRelay::ReadFault::kLonger: {
        auto bytes = relay_.Chunk(k);
        bytes.push_back(0);
        return {.status = 200, .headers = {}, .body = std::string(bytes.begin(), bytes.end())};
      }
    }
    return {.status = 500, .headers = {}, .body = ""};
  }

  FakeRelay& relay_;
  ScriptedHttpServer& server_;
  std::atomic<int64_t>& clock_;
  std::mutex mutex_;
};

enum class Carriage { kAmp, kHttps };

std::string CarriageName(const Carriage carriage) {
  return carriage == Carriage::kAmp ? "Amp" : "Https";
}

/** The test's name in a listing says the carriage. */
void PrintTo(const Carriage carriage, std::ostream* out) {
  *out << CarriageName(carriage);
}

/** The loopback relay's chunk URLs are plain http: the reader takes them in these tests. */
struct PlainHttpChunkUrls {
  PlainHttpChunkUrls() { RelayStoreTransfer::SetPlainHttpChunkUrlsForTest(true); }
  ~PlainHttpChunkUrls() { RelayStoreTransfer::SetPlainHttpChunkUrlsForTest(false); }
};

struct TransferFixture {
  TransferFixture(const Carriage carriage, std::vector<uint8_t> bytes)
      : relay(std::move(bytes)),
        server(carriage == Carriage::kHttps ? std::make_unique<ScriptedHttpServer>() : nullptr),
        https(server ? std::make_unique<HttpsFakeRelay>(relay, *server, clock) : nullptr),
        transfer(Make(carriage)) {}

  RelayStoreTransfer Make(const Carriage carriage) {
    if (carriage == Carriage::kAmp) {
      return {std::make_shared<FakeOpener>(relay), audience, World().account.account_id, World().account.Signer()};
    }
    return {StoreHttpsBinding{.base_url = server->Origin(), .now_ms = [this] { return clock.load(); }}, audience,
            World().account.account_id, World().account.Signer()};
  }

  /** A put from the hold's answer, as the relay gives it now. */
  Roe<StorePutResult> Put(IStoreChunkSource& source, const StoreTransferControl& control = {}) {
    return transfer.Put(relay.tree, relay.HoldAnswer(kReceiptNowMs + 1000), source, kReceiptNowMs, control);
  }

  PlainHttpChunkUrls plain_http;
  FakeRelay relay;
  std::atomic<int64_t> clock{kReceiptNowMs};
  std::unique_ptr<ScriptedHttpServer> server;
  std::unique_ptr<HttpsFakeRelay> https;
  std::shared_ptr<FixedRelayAudience> audience = std::make_shared<FixedRelayAudience>(kPeer);
  RelayStoreTransfer transfer;
};

/** The transfer's tests, on either carriage: what they check holds on both. */
class RelayStoreTransferTest : public ::testing::TestWithParam<Carriage> {};

INSTANTIATE_TEST_SUITE_P(Carriages, RelayStoreTransferTest, ::testing::Values(Carriage::kAmp, Carriage::kHttps),
                         [](const ::testing::TestParamInfo<Carriage>& info) { return CarriageName(info.param); });

TEST_P(RelayStoreTransferTest, APutSendsWhatTheRelayNeedsAndCompletesIt) {
  TransferFixture f(GetParam(), Pattern(5 * kC + 7));
  f.relay.has[1] = true;
  f.relay.has[4] = true;
  MemorySource source(f.relay.blob);
  std::vector<std::pair<uint64_t, uint64_t>> progress;
  const auto result =
      f.Put(source, {.progress = [&](uint64_t done, uint64_t total) { progress.emplace_back(done, total); }});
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

  const auto again = f.Put(source);
  EXPECT_TRUE(again->complete) << "nothing missing: the hold says complete";
  EXPECT_EQ(source.reads, 4);
}

TEST_P(RelayStoreTransferTest, APutOpensAgainWhileChunksPastTheListedRangesAreMissing) {
  TransferFixture f(GetParam(), Pattern(9 * kC));
  f.relay.max_ranges = 2;
  for (const uint64_t k : {1u, 3u, 5u, 7u}) {
    f.relay.has[k] = true; // five gaps of one: two ranges per open
  }
  MemorySource source(f.relay.blob);
  const auto result = f.Put(source);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_TRUE(result->complete);
  EXPECT_EQ(f.relay.opens, GetParam() == Carriage::kAmp ? 3 : 2) << "a round each, the first from the hold given";
  EXPECT_EQ(source.reads, 5);
}

TEST_P(RelayStoreTransferTest, APutOfBytesThatAreNotTheBlobsEndsWithBadChunk) {
  TransferFixture f(GetParam(), Pattern(2 * kC));
  std::vector<uint8_t> changed = f.relay.blob;
  changed[kC + 3] ^= 1;
  MemorySource source(changed);
  const auto result = f.Put(source);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk);
  EXPECT_EQ(result->outcome.chunk, 1u);
  EXPECT_FALSE(result->complete);
}

TEST(RelayStoreAmpTest, NothingOpensOnARelayedLink) {
  TransferFixture f(Carriage::kAmp, Pattern(10));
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

TEST_P(RelayStoreTransferTest, AGetChecksEveryChunkAndResumesFromWhatItHas) {
  TransferFixture f(GetParam(), Pattern(5 * kC + 7));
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

TEST_P(RelayStoreTransferTest, AGetRefusesALengthItWasNotToldBeforeTakingSpace) {
  TransferFixture f(GetParam(), Pattern(3 * kC));
  f.relay.HasAll();
  MemorySink sink;
  const auto told = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs, {.expected_length = 3 * kC - 1});
  EXPECT_EQ(told->outcome.code, StoreCode::kWrongLength);
  EXPECT_EQ(told->byte_length, 3 * kC);
  const auto bound = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs, {.max_length = 2 * kC});
  EXPECT_EQ(bound->outcome.code, StoreCode::kWrongLength);
  EXPECT_FALSE(sink.prepared);
}

TEST_P(RelayStoreTransferTest, AChunkThatFailsTheCheckEndsTheGet) {
  TransferFixture f(GetParam(), Pattern(5 * kC));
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

TEST_P(RelayStoreTransferTest, ADamagedChunkIsSkippedAndTheOthersFetched) {
  TransferFixture f(GetParam(), Pattern(5 * kC));
  f.relay.HasAll();
  f.relay.damaged = {1};
  MemorySink sink;
  const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_EQ(result->outcome.code, StoreCode::kBlobDamaged);
  EXPECT_EQ(result->outcome.chunk, 1u);
  EXPECT_EQ(result->have, (std::vector<bool>{true, false, true, true, true}));
}

TEST_P(RelayStoreTransferTest, ARefusedOpenIsItsOutcome) {
  TransferFixture f(GetParam(), Pattern(10));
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

TEST_P(RelayStoreTransferTest, CancelStopsAtTheNextMessage) {
  TransferFixture f(GetParam(), Pattern(5 * kC));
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

TEST_P(RelayStoreTransferTest, FilesGoInAndOut) {
  // One folder per carriage: the two run side by side, and on Windows they share the temp folder.
  const std::filesystem::path dir =
      std::filesystem::temp_directory_path() / ("pp_core_relay_store_test_" + CarriageName(GetParam()));
  std::filesystem::create_directories(dir);
  const std::vector<uint8_t> bytes = Pattern(2 * kC + 9, 7);
  {
    std::ofstream out(dir / "in.bin", std::ios::binary);
    out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  }
  const auto tree = BlobTreeOfFile(dir / "in.bin");
  ASSERT_TRUE(tree);
  EXPECT_EQ(tree->id(), BlobId::Of(bytes));

  TransferFixture f(GetParam(), bytes);
  FileChunkSource source(dir / "in.bin");
  ASSERT_TRUE(f.Put(source)->complete);

  std::filesystem::remove(dir / "out.bin");
  FileChunkSink sink(dir / "out.bin");
  ASSERT_TRUE(f.transfer.Get(tree->id(), sink, true, kReceiptNowMs)->complete());
  EXPECT_EQ(BlobTreeOfFile(dir / "out.bin")->id(), tree->id());
  std::filesystem::remove_all(dir);
}

// Over HTTPS only (STORE.md § Over HTTPS).

TEST(RelayStoreHttpsTest, TheCallsGoToTheirPathsAndTheirRefusalsRead) {
  ScriptedHttpServer server;
  server.SetHandler([](const ScriptedHttpServer::Request& request) {
    if (request.target == "/v1/store/hold") {
      Object extras;
      extras.set("usage", StoreUsageToJson(Usage()));
      return Refusal(413, kQuotaExceededCode, extras);
    }
    if (request.target == "/v1/store/list") {
      Object extras;
      extras.set("retry_at", int64_t{1234});
      return Refusal(429, kReadLimitCode, extras);
    }
    return Json(200, Object{});
  });
  const auto audience = std::make_shared<FixedRelayAudience>(kPeer);
  RelayStoreClient client(std::make_shared<HttpRelayTransport>(server.Origin()), audience, World().account.account_id,
                          World().account.Signer());
  const BlobId id = BlobId::Of(Pattern(10));
  const auto hold = client.Hold(id, 10, 0, StoreRead::kAccounts, kReceiptNowMs);
  ASSERT_TRUE(hold) << hold.error().message;
  EXPECT_EQ(hold->outcome.code, StoreCode::kQuotaExceeded);
  EXPECT_EQ(hold->outcome.usage, Usage()) << "what Amp's body carries stands beside the code";
  const auto list = client.List("", 10, kReceiptNowMs);
  EXPECT_EQ(list->outcome.code, StoreCode::kReadLimit);
  EXPECT_EQ(list->outcome.retry_at, 1234);
  EXPECT_TRUE(client.Release(id, kReceiptNowMs)->ok());
  EXPECT_TRUE(client.Report(id, "spam"));
  std::vector<std::string> paths;
  for (const auto& request : server.Requests()) {
    paths.push_back(request.method + " " + request.target);
  }
  EXPECT_EQ(paths, (std::vector<std::string>{"POST /v1/store/hold", "POST /v1/store/list", "POST /v1/store/release",
                                             "POST /v1/store/report"}));
}

TEST(RelayStoreHttpsTest, ARelayThatDoesNotServeTheStoreOverHttpsSaysSo) {
  TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
  f.relay.not_served = true;
  RelayStoreClient client(std::make_shared<HttpRelayTransport>(f.server->Origin()), f.audience,
                          World().account.account_id, World().account.Signer());
  const auto hold = client.Hold(f.relay.tree.id(), 2 * kC, 0, StoreRead::kAccounts, kReceiptNowMs);
  ASSERT_TRUE(hold) << hold.error().message;
  EXPECT_EQ(hold->outcome.code, StoreCode::kStoreUnavailable);
  EXPECT_EQ(hold->outcome.reason, StoreUnavailableReason::kNotServed);
  MemorySource source(f.relay.blob);
  const auto put = f.Put(source);
  ASSERT_TRUE(put) << put.error().message;
  EXPECT_EQ(put->outcome.reason, StoreUnavailableReason::kNotServed);
  MemorySink sink;
  const auto get = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  ASSERT_TRUE(get) << get.error().message;
  EXPECT_EQ(get->outcome.reason, StoreUnavailableReason::kNotServed);
  EXPECT_FALSE(sink.prepared);
}

TEST(RelayStoreHttpsTest, APutCarriesItsOpenAndProofInHeaders) {
  TransferFixture f(Carriage::kHttps, Pattern(3 * kC));
  f.relay.has[1] = true;
  MemorySource source(f.relay.blob);
  ASSERT_TRUE(f.Put(source)->complete);
  ASSERT_EQ(f.https->put_opens.size(), 2u);
  for (const Object& open : f.https->put_opens) {
    EXPECT_EQ(open.getString("account_id"), World().account.account_id);
    EXPECT_EQ(open.getString("audience"), kPeer);
    EXPECT_EQ(open.getIf<int64_t>("timestamp"), kReceiptNowMs) << "one open serves every chunk while it is fresh";
  }
  std::set<std::string> proofs(f.https->put_proofs.begin(), f.https->put_proofs.end());
  std::set<std::string> expected;
  for (const uint64_t k : {0u, 2u}) {
    expected.insert(StoreProofHeaderValue(f.relay.tree.ProofOf(k)));
  }
  EXPECT_EQ(proofs, expected);
  for (const auto& request : f.server->Requests()) {
    if (request.method == "PUT") {
      EXPECT_EQ(HeaderOf(request.head, "Content-Type"), "application/octet-stream");
      EXPECT_EQ(request.body.size(), kC) << "the body is the chunk's bytes";
    }
  }

  TransferFixture one(Carriage::kHttps, Pattern(10));
  MemorySource small(one.relay.blob);
  ASSERT_TRUE(one.Put(small)->complete);
  EXPECT_EQ(one.https->put_proofs, (std::vector<std::string>{"-"})) << "a blob of one chunk sends no proof header";
}

TEST(RelayStoreHttpsTest, APutPastTheListedRangesSendsTheSameHoldAgain) {
  TransferFixture f(Carriage::kHttps, Pattern(9 * kC));
  f.relay.max_ranges = 2;
  for (const uint64_t k : {1u, 3u, 5u, 7u}) {
    f.relay.has[k] = true;
  }
  MemorySource source(f.relay.blob);
  const auto held = f.relay.HoldAnswer(kReceiptNowMs + 5000, StoreRead::kAnyone);
  const auto result = f.transfer.Put(f.relay.tree, held, source, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_TRUE(result->complete);
  ASSERT_EQ(f.relay.hold_bodies.size(), 2u);
  for (const Object& hold : f.relay.hold_bodies) {
    EXPECT_EQ(hold.getIf<int64_t>("until"), kReceiptNowMs + 5000);
    EXPECT_EQ(hold.getString("read"), "anyone");
    EXPECT_EQ(hold.getIf<int64_t>("byte_length"), static_cast<int64_t>(9 * kC));
  }
  MemorySource again(f.relay.blob);
  EXPECT_FALSE(f.transfer.Put(f.relay.tree, again, kReceiptNowMs)) << "over HTTPS a put starts from the hold";
}

/** A source whose every read moves the clock on by a minute and a second. */
class SlowSource : public MemorySource {
public:
  SlowSource(const std::vector<uint8_t>& bytes, std::atomic<int64_t>& clock) : MemorySource(bytes), clock_(clock) {}
  Roe<std::vector<uint8_t>> ReadChunk(const uint64_t index, const uint64_t size) override {
    clock_ += 61'000;
    return MemorySource::ReadChunk(index, size);
  }

private:
  std::atomic<int64_t>& clock_;
};

TEST(RelayStoreHttpsTest, AnOpenIsSignedAfreshAtAMinuteOldAndOnceAfterA401) {
  TransferFixture f(Carriage::kHttps, Pattern(3 * kC));
  SlowSource source(f.relay.blob, f.clock);
  ASSERT_TRUE(f.Put(source)->complete);
  std::set<int64_t> stamps;
  for (const Object& open : f.https->put_opens) {
    stamps.insert(open.getIf<int64_t>("timestamp").value_or(0));
  }
  EXPECT_EQ(stamps, (std::set<int64_t>{kReceiptNowMs + 61'000, kReceiptNowMs + 122'000, kReceiptNowMs + 183'000}))
      << "each chunk found the open a minute old; a fresh one moves on from the caller's timestamp";

  TransferFixture refused(Carriage::kHttps, Pattern(3 * kC));
  refused.relay.refuse_401 = 3;
  MemorySource all(refused.relay.blob);
  ASSERT_TRUE(refused.Put(all)->complete) << "each put refused 401 tried once more";
  std::set<std::string> signatures;
  for (const Object& open : refused.https->put_opens) {
    signatures.insert(open.getString("signature").value_or(""));
  }
  EXPECT_EQ(signatures.size(), 1u) << "the puts that carried the same open share one fresh open";

  TransferFixture g(Carriage::kHttps, Pattern(2 * kC));
  g.relay.HasAll();
  g.relay.refuse_401 = 1;
  MemorySink sink;
  const auto got = g.transfer.Get(g.relay.tree.id(), sink, true, kReceiptNowMs);
  ASSERT_TRUE(got) << got.error().message;
  EXPECT_TRUE(got->complete()) << "a fresh open after the 401";
  g.relay.refuse_401 = 2;
  MemorySink twice;
  EXPECT_FALSE(g.transfer.Get(g.relay.tree.id(), twice, true, kReceiptNowMs)) << "once more, not again";
}

TEST(RelayStoreHttpsTest, AChunkUrlIsAskedAgainOnlyWhenItsTimeHasPassed) {
  TransferFixture f(Carriage::kHttps, Pattern(3 * kC));
  f.relay.HasAll();
  f.relay.read_faults[1] = FakeRelay::ReadFault::kExpiredOnce;
  MemorySink sink;
  const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
  ASSERT_TRUE(result) << result.error().message;
  EXPECT_TRUE(result->complete()) << "asked again; it says nothing against the relay";
  EXPECT_EQ(f.https->reads.size(), 4u);

  TransferFixture twice(Carriage::kHttps, Pattern(3 * kC));
  twice.relay.HasAll();
  twice.relay.read_faults[1] = FakeRelay::ReadFault::kExpired;
  MemorySink again;
  EXPECT_FALSE(twice.transfer.Get(twice.relay.tree.id(), again, true, kReceiptNowMs))
      << "a URL whose time passed twice: the transfer ends, to be tried again";

  TransferFixture early(Carriage::kHttps, Pattern(3 * kC));
  early.relay.HasAll();
  early.relay.read_faults[1] = FakeRelay::ReadFault::kRefused;
  MemorySink refused;
  const auto dropped = early.transfer.Get(early.relay.tree.id(), refused, true, kReceiptNowMs);
  ASSERT_TRUE(dropped) << dropped.error().message;
  EXPECT_EQ(dropped->outcome.code, StoreCode::kBadChunk) << "refused in its time: another source";
  EXPECT_EQ(dropped->outcome.chunk, 1u);

  // A refusal is any answer but 200, however long its page: a small chunk's longer page is still read as a refusal.
  for (const auto fault : {FakeRelay::ReadFault::kExpiredOnce, FakeRelay::ReadFault::kRefused}) {
    TransferFixture one_small_chunk(Carriage::kHttps, Pattern(kC + 10));
    one_small_chunk.relay.HasAll();
    one_small_chunk.relay.read_faults[1] = fault;
    one_small_chunk.relay.refusal_page = std::string(300, 'x');
    MemorySink got;
    const auto read = one_small_chunk.transfer.Get(one_small_chunk.relay.tree.id(), got, true, kReceiptNowMs);
    ASSERT_TRUE(read) << read.error().message;
    if (fault == FakeRelay::ReadFault::kExpiredOnce) {
      EXPECT_TRUE(read->complete())
          << "a 10-byte chunk's URL refused in its last 5 s with a 300-byte page: asked again";
    } else {
      EXPECT_EQ(read->outcome.code, StoreCode::kBadChunk) << "refused in its time, with a long page: dropped";
      EXPECT_EQ(read->outcome.chunk, 1u);
    }
  }
}

TEST(RelayStoreHttpsTest, TheReaderTakesNothingOnTrustFromAChunkUrl) {
  const ScopedRelayClientHeaderForTest client_header("pp-test/1.0 linux");
  {
    TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
    f.relay.HasAll();
    MemorySink sink;
    ASSERT_TRUE(f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs)->complete());
    ASSERT_EQ(f.https->read_heads.size(), 2u);
    for (const std::string& head : f.https->read_heads) {
      EXPECT_EQ(head.find("X-PP-"), std::string::npos) << "none of the app's headers";
      EXPECT_EQ(head.find("Cookie"), std::string::npos);
      EXPECT_EQ(head.find("Authorization"), std::string::npos);
    }
    for (const auto& request : f.server->Requests()) {
      if (request.method == "POST") {
        EXPECT_EQ(HeaderOf(request.head, kRelayClientHeaderName), "pp-test/1.0 linux") << "the relay's calls carry it";
      }
    }
  }
  const auto dropped = [](const std::function<void(TransferFixture&)>& setup) {
    TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
    f.relay.HasAll();
    setup(f);
    MemorySink sink;
    auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
    return std::pair{std::move(result), f.https->reads.size()};
  };
  {
    const auto [result, reads] = dropped(
        [](TransferFixture& f) { f.relay.urls[1] = "http://user:pass@" + f.server->Origin().substr(7) + "/c/1"; });
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk) << "credentials in the URL";
    EXPECT_EQ(result->outcome.chunk, 1u);
    EXPECT_LE(reads, 1u) << "the URL with credentials was never read";
  }
  {
    const auto [result, reads] =
        dropped([](TransferFixture& f) { f.relay.urls[1] = "ftp://" + f.server->Origin().substr(7) + "/c/1"; });
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk) << "https only";
  }
  {
    const auto [result, reads] =
        dropped([](TransferFixture& f) { f.relay.read_faults[1] = FakeRelay::ReadFault::kRedirect; });
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk) << "a redirect is a refusal, not followed";
    EXPECT_EQ(reads, 2u) << "the redirect's target was not read";
  }
  {
    const auto [result, reads] =
        dropped([](TransferFixture& f) { f.relay.read_faults[1] = FakeRelay::ReadFault::kLonger; });
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk) << "no more than the chunk's length is read";
    EXPECT_EQ(result->outcome.chunk, 1u);
  }
  {
    const auto [result, reads] = dropped([](TransferFixture& f) {
      // Another host than the relay's: public addresses only, and loopback is not one.
      f.relay.urls[1] = "https://localhost:" + std::to_string(f.server->Port()) + "/c/1";
    });
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk) << "a host of the relay's choice, at a public address only";
    EXPECT_EQ(result->outcome.chunk, 1u);
    EXPECT_LE(reads, 1u) << "nothing connected to it";
  }
}

/** A host that takes the connection and never answers: a socket that listens and never accepts. */
struct SilentHost {
  SilentHost() {
    auto listener = sockets::Listen("127.0.0.1", 0);
    if (!listener) {
      throw std::runtime_error("silent host: " + listener.error().message);
    }
    socket.Reset(listener->socket);
    port = listener->port;
  }
  std::string Url(const uint64_t chunk) const {
    return "http://127.0.0.1:" + std::to_string(port) + "/c/" + std::to_string(chunk);
  }
  sockets::OwnedSocket socket;
  unsigned short port = 0;
};

TEST(RelayStoreHttpsTest, AnEndedTransferDoesNotWaitForTheReadsStillInFlight) {
  using Clock = std::chrono::steady_clock;
  const SilentHost silent;
  {
    TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
    f.relay.HasAll();
    f.relay.tamper = {0};
    f.relay.urls[1] = silent.Url(1);
    MemorySink sink;
    const auto began = Clock::now();
    const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk) << "chunk 0 failed its check";
    EXPECT_LT(Clock::now() - began, std::chrono::seconds(3)) << "the silent read was ended, not waited for";
  }
  {
    TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
    f.relay.HasAll();
    f.relay.urls[1] = silent.Url(1);
    MemorySink sink;
    std::atomic<bool> fetched{false};
    const auto began = Clock::now();
    const auto result = f.transfer.Get(
        f.relay.tree.id(), sink, true, kReceiptNowMs, {},
        {.progress = [&](uint64_t, uint64_t) { fetched = true; }, .cancelled = [&] { return fetched.load(); }});
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_TRUE(result->cancelled);
    EXPECT_TRUE(result->have[0]);
    EXPECT_LT(Clock::now() - began, std::chrono::seconds(3)) << "a cancel ends the silent read at once";
  }
  {
    // Chunk 0 never answers and chunk 1 is refused at once: the refusal is seen when it comes, as a refusal in time.
    TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
    f.relay.HasAll();
    f.relay.urls[0] = silent.Url(0);
    f.relay.read_faults[1] = FakeRelay::ReadFault::kRefused;
    MemorySink sink;
    const auto began = Clock::now();
    const auto result = f.transfer.Get(f.relay.tree.id(), sink, true, kReceiptNowMs);
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->outcome.code, StoreCode::kBadChunk);
    EXPECT_EQ(result->outcome.chunk, 1u);
    EXPECT_LT(Clock::now() - began, std::chrono::seconds(3));
  }
#if defined(__linux__)
  for (const bool cancel : {false, true}) {
    // Chunk 1's host is a name whose lookup takes five seconds: ending the transfer does not wait for the lookup.
    TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
    f.relay.HasAll();
    if (!cancel) {
      f.relay.tamper = {0};
    }
    f.relay.urls[1] = std::string("https://") + kSlowName + "/c/1";
    MemorySink sink;
    std::atomic<bool> fetched{false};
    const auto began = Clock::now();
    const auto result = f.transfer.Get(
        f.relay.tree.id(), sink, true, kReceiptNowMs, {},
        {.progress = [&](uint64_t, uint64_t) { fetched = cancel; }, .cancelled = [&] { return fetched.load(); }});
    ASSERT_TRUE(result) << result.error().message;
    EXPECT_EQ(result->cancelled, cancel);
    EXPECT_LT(Clock::now() - began, std::chrono::seconds(2))
        << (cancel ? "a cancel" : "a bad chunk") << " ends the transfer while a name is still being looked up";
  }
#endif
}

TEST(RelayStoreHttpsTest, APutRefusalNamesAChunkOnlyWhenItIsTheChunks) {
  TransferFixture f(Carriage::kHttps, Pattern(2 * kC));
  f.relay.refuse_open = std::pair<long, std::string>{503, kStoreUnavailableCode};
  MemorySource source(f.relay.blob);
  const auto refused = f.Put(source);
  ASSERT_TRUE(refused) << refused.error().message;
  EXPECT_EQ(refused->outcome.code, StoreCode::kStoreUnavailable);
  EXPECT_FALSE(refused->outcome.chunk) << "store_unavailable is not a chunk's fault";

  TransferFixture g(Carriage::kHttps, Pattern(2 * kC));
  std::vector<uint8_t> changed = g.relay.blob;
  changed[kC + 3] ^= 1;
  g.relay.has[0] = true;
  MemorySource bad(changed);
  const auto bad_chunk = g.Put(bad);
  ASSERT_TRUE(bad_chunk) << bad_chunk.error().message;
  EXPECT_EQ(bad_chunk->outcome.code, StoreCode::kBadChunk);
  EXPECT_EQ(bad_chunk->outcome.chunk, 1u) << "bad_chunk is the chunk this put carried";
}

} // namespace
} // namespace pp::core
