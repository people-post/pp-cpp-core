// The store's bytes over HTTPS (STORE.md § Over HTTPS): a put per chunk, a get that gives each chunk's URL, and the
// reader that takes nothing on trust from that URL.

#include "core/net/internal/StoreCarrier.h"

#include "core/net/HttpClient.h"
#include "core/net/HttpRelayTransport.h"
#include "core/tls/RelayClientHeader.h"

#include "common/ValueJson.h"

#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <deque>
#include <future>
#include <map>
#include <set>
#include <utility>

namespace pp::core {

namespace {

std::atomic<bool> g_plain_http_chunk_urls_for_test{false};

/** A fresh open is signed once the one in use is this old (relays take a timestamp for longer). */
constexpr int64_t kOpenFreshMs = 60'000;
/** A chunk URL refused in the last this many ms of its time is read as expired. */
constexpr int64_t kUrlLastMs = 5'000;
constexpr uint64_t kUrlTtlMinS = 60;
constexpr uint64_t kUrlTtlMaxS = 300;
/** A chunk's put or read: up to 1 MiB each way. */
constexpr HttpTimeout kChunkTimeout{.total_s = 120, .connect_s = 10};

int64_t SystemNowMs() {
  return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
      .count();
}

Value U64Value(const uint64_t v) {
  return Value(static_cast<int64_t>(v));
}

std::string Lower(std::string text) {
  std::transform(text.begin(), text.end(), text.begin(),
                 [](const unsigned char c) { return static_cast<char>(std::tolower(c)); });
  return text;
}

/** A URL's scheme, host, and whether it carries credentials; nullopt when it does not parse. */
struct UrlParts {
  std::string scheme;
  std::string host;
  bool credentials = false;
};

std::optional<UrlParts> ReadUrl(const std::string& url) {
  CURLU* handle = curl_url();
  if (handle == nullptr) {
    return std::nullopt;
  }
  std::optional<UrlParts> out;
  if (curl_url_set(handle, CURLUPART_URL, url.c_str(), 0) == CURLUE_OK) {
    const auto part = [&](const CURLUPart which) -> std::optional<std::string> {
      char* text = nullptr;
      if (curl_url_get(handle, which, &text, 0) != CURLUE_OK || text == nullptr) {
        return std::nullopt;
      }
      std::string value(text);
      curl_free(text);
      return value;
    };
    const auto scheme = part(CURLUPART_SCHEME);
    const auto host = part(CURLUPART_HOST);
    if (scheme && host && !host->empty()) {
      out = UrlParts{.scheme = Lower(*scheme),
                     .host = Lower(*host),
                     .credentials = part(CURLUPART_USER).has_value() || part(CURLUPART_PASSWORD).has_value()};
    }
  }
  curl_url_cleanup(handle);
  return out;
}

RelayAnswer AnswerOf(const HttpResponse& response) {
  return RelayAnswer{.status = response.status_code, .body = response.body};
}

/**
 * The open a transfer's requests carry: one serves many requests, and a fresh one is signed once it is 60 s old on
 * this device's clock, or after the relay refused it 401. A fresh open's timestamp moves on from the caller's by the
 * time that passed.
 */
class HttpsOpen {
public:
  HttpsOpen(const StoreAccount& account, std::string op, BlobId blob_id, const bool signed_open,
            const int64_t timestamp, std::function<int64_t()> now_ms)
      : account_(account),
        op_(std::move(op)),
        blob_id_(std::move(blob_id)),
        signed_open_(signed_open),
        timestamp_(timestamp),
        now_ms_(std::move(now_ms)),
        began_ms_(now_ms_()) {}

  /** The open to send now. */
  Roe<Object> Current() {
    if (!body_ || (signed_open_ && now_ms_() - signed_ms_ >= kOpenFreshMs)) {
      return Renew();
    }
    return *body_;
  }

  /** A fresh open (after a 401). */
  Roe<Object> Renew() {
    ++generation_;
    signed_ms_ = now_ms_();
    auto body = StoreOpenBody(account_, op_, blob_id_, signed_open_, Timestamp());
    if (!body) {
      return body.error();
    }
    body_ = std::move(body.value());
    return *body_;
  }

  /** The caller's timestamp, moved on by the time since the transfer began. */
  int64_t Timestamp() const { return timestamp_ + std::max<int64_t>(0, now_ms_() - began_ms_); }
  int64_t NowMs() const { return now_ms_(); }
  /** Which open Current gives: one more with each signed afresh. */
  int Generation() const { return generation_; }

private:
  const StoreAccount& account_;
  std::string op_;
  BlobId blob_id_;
  bool signed_open_ = false;
  int64_t timestamp_ = 0;
  std::function<int64_t()> now_ms_;
  int64_t began_ms_ = 0;
  int64_t signed_ms_ = 0;
  int generation_ = 0;
  std::optional<Object> body_;
};

class HttpsPutCarriage : public IStorePutCarriage {
public:
  HttpsPutCarriage(const StoreHttpsBinding& binding, const StoreAccount& account, const BlobTree& tree,
                   const StoreHoldAnswer* held, const int64_t timestamp)
      : binding_(binding),
        account_(account),
        tree_(tree),
        held_(held != nullptr ? std::optional<StoreHoldAnswer>(*held) : std::nullopt),
        open_(account, "put", tree.id(), true, timestamp, binding.now_ms),
        chunks_url_(binding.base_url + "/v1/store/blobs/" + tree.id().ToString() + "/chunks/") {}

  Roe<StorePutRound> Round() override {
    if (!held_) {
      return Error("relay store: a put over HTTPS starts from the hold's answer");
    }
    if (rounds_++ > 0) {
      // What is still missing past the first 64 ranges: the same hold again changes nothing and answers `need`.
      RelayStoreClient client(std::make_shared<HttpRelayTransport>(binding_.base_url, binding_.public_only),
                              account_.audience, account_.account_id, account_.sign);
      auto again = client.Hold(tree_.id(), tree_.byte_length(), held_->until, held_->read, open_.Timestamp());
      if (!again) {
        return again.error();
      }
      if (!again->outcome.ok()) {
        return StorePutRound{.outcome = again->outcome};
      }
      held_ = std::move(*again->answer);
    }
    if (held_->state == StoreState::kComplete) {
      return StorePutRound{.complete = true};
    }
    if (held_->chunk_count != tree_.chunk_count()) {
      return Error("relay store: the hold's answer does not match the blob");
    }
    return StorePutRound{.need = held_->need};
  }

  Roe<void> Send(const uint64_t chunk, const std::span<const BlobHash> proof, std::vector<uint8_t> bytes) override {
    auto open = open_.Current();
    if (!open) {
      return open.error();
    }
    InFlight sent{.chunk = chunk,
                  .url = chunks_url_ + std::to_string(chunk),
                  .proof = StoreProofHeaderValue(proof),
                  .bytes = std::make_shared<const std::string>(bytes.begin(), bytes.end()),
                  .open_generation = open_.Generation()};
    sent.answer = Launch(sent, *open);
    in_flight_.push_back(std::move(sent));
    return {};
  }

  Roe<StorePutAnswer> Next() override {
    if (in_flight_.empty()) {
      return Error("relay store: no chunk in flight");
    }
    InFlight sent = std::move(in_flight_.front());
    in_flight_.pop_front();
    auto response = sent.answer.get();
    if (response && response->status_code == 401) {
      // The relay no longer takes the open: a fresh one, once (signed once for the puts that carried the same open).
      auto open = sent.open_generation == open_.Generation() ? open_.Renew() : open_.Current();
      if (!open) {
        return open.error();
      }
      response = Launch(sent, *open).get();
    }
    if (!response) {
      return response.error();
    }
    auto outcome = StoreOutcomeOfAnswer(account_.audience.get(), "put", AnswerOf(*response));
    if (!outcome) {
      return outcome.error();
    }
    if (!outcome->ok()) {
      if (!outcome->chunk) {
        outcome->chunk = sent.chunk;
      }
      return StorePutAnswer{.outcome = *outcome};
    }
    const Object body = TryParseObject(response->body).value_or(Object{});
    const auto need_count = body.getNonNegInt("need_count");
    if (body.getNonNegInt("chunk") != sent.chunk || !need_count) {
      return Error("relay store: a put answer names no chunk in flight");
    }
    return StorePutAnswer{.chunk = sent.chunk,
                          .need_count = *need_count,
                          .complete = body.getString("state").value_or("") == StoreStateName(StoreState::kComplete)};
  }

private:
  struct InFlight {
    uint64_t chunk = 0;
    std::string url;
    std::string proof;
    std::shared_ptr<const std::string> bytes;
    int open_generation = 0;
    std::future<Roe<HttpResponse>> answer;
  };

  /** The chunk's PUT, on its own thread (at most 4 at once: the transfer's bound). */
  std::future<Roe<HttpResponse>> Launch(const InFlight& sent, const Object& open) const {
    auto headers = WithRelayClientHeader({{"Content-Type", "application/octet-stream"},
                                          {kStoreOpenHeader, StoreOpenHeaderValue(open)},
                                          {"Expect", ""}}); // the bytes go at once: no wait for a 100-continue
    if (!sent.proof.empty()) {
      headers[kStoreProofHeader] = sent.proof;
    }
    return std::async(std::launch::async, [url = sent.url, bytes = sent.bytes, headers = std::move(headers),
                                           public_only = binding_.public_only] {
      return HttpClient::Put(url, *bytes, headers, kMaxHttpClientBodyBytes, kChunkTimeout, public_only);
    });
  }

  const StoreHttpsBinding& binding_;
  const StoreAccount& account_;
  const BlobTree& tree_;
  std::optional<StoreHoldAnswer> held_;
  HttpsOpen open_;
  std::string chunks_url_;
  int rounds_ = 0;
  std::deque<InFlight> in_flight_;
};

class HttpsGetCarriage : public IStoreGetCarriage {
public:
  HttpsGetCarriage(const StoreHttpsBinding& binding, const StoreAccount& account, const BlobId& blob_id,
                   const bool signed_open, const int64_t timestamp)
      : binding_(binding),
        account_(account),
        open_(account, "get", blob_id, signed_open, timestamp, binding.now_ms),
        base_host_(ReadUrl(binding.base_url).value_or(UrlParts{}).host) {}

  Roe<StoreGetOpening> Open() override {
    auto answer = PostGet({});
    if (!answer) {
      return answer.error();
    }
    if (!answer->first.ok()) {
      return StoreGetOpening{.outcome = answer->first};
    }
    const Object& body = answer->second;
    const auto byte_length = body.getNonNegInt("byte_length");
    const auto chunk_count = body.getNonNegInt("chunk_count");
    if (!byte_length || !chunk_count) {
      return Error("relay store: the get's answer does not read");
    }
    byte_length_ = *byte_length;
    chunk_count_ = *chunk_count;
    return StoreGetOpening{.byte_length = byte_length_, .chunk_count = chunk_count_};
  }

  Roe<void> Ask(const uint64_t chunk) override {
    to_ask_.push_back(chunk);
    return {};
  }

  Roe<StoreGotChunk> Next() override {
    while (true) {
      if (!to_ask_.empty()) {
        auto asked = AskUrls();
        if (!asked) {
          return asked.error();
        }
        if (!asked->ok()) {
          return StoreGotChunk{.outcome = *asked};
        }
      }
      if (!ready_.empty()) {
        StoreGotChunk got = std::move(ready_.front());
        ready_.pop_front();
        return got;
      }
      if (reads_.empty()) {
        return Error("relay store: no chunk asked");
      }
      Read read = std::move(reads_.front());
      reads_.pop_front();
      auto response = read.answer.get();
      if (!response) {
        return response.error();
      }
      if (response->status_code == 200) {
        return StoreGotChunk{.chunk = read.chunk,
                             .proof = std::move(read.proof),
                             .bytes = std::vector<uint8_t>(response->body.begin(), response->body.end())};
      }
      // Refused: in the URL's last 5 s (or after) its time has passed, and it is asked for again; earlier, it is
      // dropped and the reader uses another source.
      if (open_.NowMs() - read.given_ms < url_ttl_ms_ - kUrlLastMs) {
        return StoreGotChunk{.outcome = {.code = StoreCode::kBadChunk, .chunk = read.chunk}};
      }
      if (!asked_again_.insert(read.chunk).second) {
        return Error("relay store: a chunk's URL ran out of time twice");
      }
      to_ask_.push_back(read.chunk);
    }
  }

private:
  struct Read {
    uint64_t chunk = 0;
    std::vector<std::string> proof;
    int64_t given_ms = 0;
    std::future<Roe<HttpResponse>> answer;
  };

  /** POST /v1/store/get for `chunks`: a refusal's outcome, or the answer's body. One fresh open after a 401. */
  Roe<std::pair<StoreOutcome, Object>> PostGet(const std::vector<uint64_t>& chunks) {
    std::vector<Value> numbers;
    for (const uint64_t k : chunks) {
      numbers.push_back(U64Value(k));
    }
    Roe<HttpResponse> response = Error("relay store: not asked");
    for (int attempt = 0; attempt < 2; ++attempt) {
      auto open = attempt == 0 ? open_.Current() : open_.Renew();
      if (!open) {
        return open.error();
      }
      Object body = std::move(open.value());
      body.set("chunks", Object::array(numbers));
      response = HttpClient::Post(binding_.base_url + "/v1/store/get", DumpJson(body),
                                  WithRelayClientHeader({{"Content-Type", "application/json"}}),
                                  kMaxHttpClientBodyBytes, HttpTimeout{}, binding_.public_only);
      if (!response || response->status_code != 401) {
        break;
      }
    }
    if (!response) {
      return response.error();
    }
    auto outcome = StoreOutcomeOfAnswer(account_.audience.get(), "get", AnswerOf(*response));
    if (!outcome) {
      return outcome.error();
    }
    if (!outcome->ok()) {
      return std::pair{*outcome, Object{}};
    }
    auto body = TryParseObject(response->body);
    const auto ttl_s = body ? body->getNonNegInt("url_ttl_s") : std::nullopt;
    if (!body || !ttl_s || *ttl_s < kUrlTtlMinS || *ttl_s > kUrlTtlMaxS) {
      return Error("relay store: the get's answer does not read");
    }
    url_ttl_ms_ = static_cast<int64_t>(*ttl_s) * 1000;
    return std::pair{StoreOutcome{}, std::move(*body)};
  }

  /** Asks for the URLs of the chunks waiting, and begins reading each. A refusal of the whole request comes back. */
  Roe<StoreOutcome> AskUrls() {
    const std::vector<uint64_t> chunks(to_ask_.begin(), to_ask_.end());
    to_ask_.clear();
    auto answer = PostGet(chunks);
    if (!answer) {
      return answer.error();
    }
    if (!answer->first.ok()) {
      return answer->first;
    }
    const int64_t given_ms = open_.NowMs();
    const Object& body = answer->second;
    const Array* listed = body.getArray("chunks");
    if (body.getNonNegInt("byte_length") != byte_length_ || body.getNonNegInt("chunk_count") != chunk_count_ ||
        listed == nullptr) {
      return Error("relay store: the get's answer is not the blob's");
    }
    std::set<uint64_t> waiting(chunks.begin(), chunks.end());
    for (const Value& element : listed->elements) {
      const auto* entry_ptr = std::get_if<ObjectPtr>(&element);
      const Object* entry = entry_ptr != nullptr ? entry_ptr->get() : nullptr;
      const auto chunk = entry != nullptr ? entry->getNonNegInt("chunk") : std::nullopt;
      if (!chunk || waiting.erase(*chunk) == 0) {
        return Error("relay store: a get answer names no chunk asked");
      }
      if (entry->getString("code").value_or("") == kBlobDamagedCode) {
        ready_.push_back({.outcome = {.code = StoreCode::kBlobDamaged, .chunk = *chunk}});
        continue;
      }
      const auto url = entry->getString("url");
      const Array* proof_json = entry->getArray("proof");
      if (!url || proof_json == nullptr) {
        return Error("relay store: a get answer gives no URL");
      }
      Read read{.chunk = *chunk, .given_ms = given_ms};
      for (const Value& hash : proof_json->elements) {
        const auto* text = std::get_if<std::string>(&hash);
        read.proof.push_back(text != nullptr ? *text : std::string());
      }
      const auto restrict = ReaderTakes(*url);
      if (!restrict) {
        ready_.push_back({.outcome = {.code = StoreCode::kBadChunk, .chunk = *chunk}}); // dropped: another source
        continue;
      }
      // Nothing that names the reader: no headers, cookies or credentials; no redirect; no more than the chunk.
      read.answer = std::async(
          std::launch::async, [url = *url, length = BlobChunkSize(byte_length_, *chunk), restrict = * restrict] {
            return HttpClient::Get(url, {}, static_cast<size_t>(length), kChunkTimeout, restrict, false);
          });
      reads_.push_back(std::move(read));
    }
    if (!waiting.empty()) {
      return Error("relay store: a get answer leaves a chunk out");
    }
    return StoreOutcome{};
  }

  /**
   * Whether the reader takes a chunk URL: https only, no credentials in it. The relay's own host is read as the relay
   * is (public addresses only when the binding is); any other host only at public addresses, checked when
   * connecting. The value: whether the read is held to public addresses; nullopt for a URL not taken.
   */
  std::optional<bool> ReaderTakes(const std::string& url) const {
    const auto parts = ReadUrl(url);
    if (!parts || parts->credentials) {
      return std::nullopt;
    }
    const bool plain_http_ok = g_plain_http_chunk_urls_for_test.load() && parts->scheme == "http";
    if (parts->scheme != "https" && !plain_http_ok) {
      return std::nullopt;
    }
    return parts->host == base_host_ ? binding_.public_only : true;
  }

  const StoreHttpsBinding& binding_;
  const StoreAccount& account_;
  HttpsOpen open_;
  std::string base_host_;
  uint64_t byte_length_ = 0;
  uint64_t chunk_count_ = 0;
  int64_t url_ttl_ms_ = 0;
  std::deque<uint64_t> to_ask_;
  std::deque<StoreGotChunk> ready_;
  std::deque<Read> reads_;
  std::set<uint64_t> asked_again_;
};

class HttpsStoreCarrier : public StoreCarrier {
public:
  HttpsStoreCarrier(StoreHttpsBinding binding, StoreAccount account)
      : binding_(std::move(binding)), account_(std::move(account)) {
    if (!binding_.now_ms) {
      binding_.now_ms = SystemNowMs;
    }
  }

  std::unique_ptr<IStorePutCarriage> BeginPut(const BlobTree& tree, const StoreHoldAnswer* held,
                                              const int64_t timestamp,
                                              const StoreTransferControl& /*control*/) const override {
    return std::make_unique<HttpsPutCarriage>(binding_, account_, tree, held, timestamp);
  }

  std::unique_ptr<IStoreGetCarriage> BeginGet(const BlobId& blob_id, const bool signed_open, const int64_t timestamp,
                                              const StoreTransferControl& /*control*/) const override {
    return std::make_unique<HttpsGetCarriage>(binding_, account_, blob_id, signed_open, timestamp);
  }

private:
  StoreHttpsBinding binding_;
  StoreAccount account_;
};

} // namespace

void RelayStoreTransfer::SetPlainHttpChunkUrlsForTest(const bool allow) {
  g_plain_http_chunk_urls_for_test.store(allow);
}

std::shared_ptr<const StoreCarrier> MakeHttpsStoreCarrier(StoreHttpsBinding binding, StoreAccount account) {
  return std::make_shared<HttpsStoreCarrier>(std::move(binding), std::move(account));
}

} // namespace pp::core
