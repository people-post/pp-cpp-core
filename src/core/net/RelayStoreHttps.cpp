// The store's bytes over HTTPS (STORE.md § Over HTTPS): a put per chunk, a get that gives each chunk's URL, and the
// reader that takes nothing on trust from that URL.

#include "core/net/internal/StoreCarrier.h"

#include "core/net/HttpClient.h"
#include "core/net/HttpRelayTransport.h"
#include "core/net/internal/HttpTransfers.h"
#include "core/tls/RelayClientHeader.h"

#include "common/ValueJson.h"

#include <curl/curl.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <deque>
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

/** Each request ended by a cancel ends at once: a carriage looks at `cancelled` this often while it waits. */
constexpr std::chrono::milliseconds kCancelPoll{100};
/** The tag of a get's request for URLs: no chunk has this number. */
constexpr uint64_t kAskTag = UINT64_MAX;

/** The next result, or nullopt when the transfer was cancelled first (what is still running ends with `transfers`). */
Roe<std::optional<HttpTransferResult>> NextResult(HttpTransfers& transfers, const StoreTransferControl& control) {
  while (true) {
    if (control.cancelled && control.cancelled()) {
      return std::optional<HttpTransferResult>{};
    }
    if (transfers.Pending() == 0) {
      return Error("relay store: nothing in flight");
    }
    if (auto result = transfers.Next(kCancelPoll)) {
      return std::optional<HttpTransferResult>{std::move(*result)};
    }
  }
}

/** The relay itself gave no answer: the transfer ends, to be tried again. */
Error NoAnswer(const HttpTransferResult& result) {
  if (result.error) {
    return *result.error;
  }
  return Error(result.ended == HttpTransferResult::Ended::kTooLong ? "relay store: the relay's answer is too long"
                                                                   : "relay store: the relay's address was refused");
}

RelayAnswer AnswerOf(const HttpTransferResult& result) {
  return RelayAnswer{.status = result.status_code, .body = result.body};
}

class HttpsPutCarriage : public IStorePutCarriage {
public:
  HttpsPutCarriage(const StoreHttpsBinding& binding, const StoreAccount& account, const BlobTree& tree,
                   const StoreHoldAnswer* held, const int64_t timestamp, const StoreTransferControl& control)
      : binding_(binding),
        account_(account),
        tree_(tree),
        control_(control),
        held_(held != nullptr ? std::optional<StoreHoldAnswer>(*held) : std::nullopt),
        open_(account, "put", tree.id(), true, timestamp, binding.now_ms),
        chunks_url_(binding.base_url + "/v1/store/blobs/" + tree.id().ToString() + "/chunks/"),
        transfers_(binding.now_ms) {}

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
    Sent sent{.proof = StoreProofHeaderValue(proof),
              .bytes = std::make_shared<const std::string>(bytes.begin(), bytes.end()),
              .open_generation = open_.Generation()};
    Start(chunk, sent, *open);
    sent_[chunk] = std::move(sent);
    return {};
  }

  Roe<StorePutAnswer> Next() override {
    while (true) {
      auto ended = NextResult(transfers_, control_);
      if (!ended) {
        return ended.error();
      }
      if (!*ended) {
        return StorePutAnswer{.cancelled = true};
      }
      const HttpTransferResult& result = **ended;
      const auto found = sent_.find(result.tag);
      if (found == sent_.end()) {
        return Error("relay store: a put answer names no chunk in flight");
      }
      if (result.ended == HttpTransferResult::Ended::kAnswered && result.status_code == 401 && !found->second.retried) {
        // The relay no longer takes the open: a fresh one, once (signed once for the puts that carried the same
        // open).
        found->second.retried = true;
        auto open = found->second.open_generation == open_.Generation() ? open_.Renew() : open_.Current();
        if (!open) {
          return open.error();
        }
        found->second.open_generation = open_.Generation();
        Start(result.tag, found->second, *open);
        continue;
      }
      sent_.erase(found);
      if (result.ended != HttpTransferResult::Ended::kAnswered) {
        return NoAnswer(result);
      }
      auto outcome = StoreOutcomeOfAnswer(account_.audience.get(), "put", AnswerOf(result));
      if (!outcome) {
        return outcome.error();
      }
      if (!outcome->ok()) {
        if (outcome->code == StoreCode::kBadChunk && !outcome->chunk) {
          outcome->chunk = result.tag; // the chunk this put carried; other refusals are not a chunk's
        }
        return StorePutAnswer{.outcome = *outcome};
      }
      const Object body = TryParseObject(result.body).value_or(Object{});
      const auto need_count = body.getNonNegInt("need_count");
      if (body.getNonNegInt("chunk") != result.tag || !need_count) {
        return Error("relay store: a put answer names no chunk in flight");
      }
      return StorePutAnswer{.chunk = result.tag,
                            .need_count = *need_count,
                            .complete = body.getString("state").value_or("") == StoreStateName(StoreState::kComplete)};
    }
  }

private:
  struct Sent {
    std::string proof;
    std::shared_ptr<const std::string> bytes;
    int open_generation = 0;
    bool retried = false;
  };

  /** The chunk's PUT, beside the others in flight (at most 4: the transfer's bound). */
  void Start(const uint64_t chunk, const Sent& sent, const Object& open) {
    auto headers = WithRelayClientHeader({{"Content-Type", "application/octet-stream"},
                                          {kStoreOpenHeader, StoreOpenHeaderValue(open)},
                                          {"Expect", ""}}); // the bytes go at once: no wait for a 100-continue
    if (!sent.proof.empty()) {
      headers[kStoreProofHeader] = sent.proof;
    }
    transfers_.Start(HttpTransferRequest{.tag = chunk,
                                         .method = "PUT",
                                         .url = chunks_url_ + std::to_string(chunk),
                                         .body = sent.bytes,
                                         .headers = std::move(headers),
                                         .restrict_to_public_https = binding_.public_only});
  }

  const StoreHttpsBinding& binding_;
  const StoreAccount& account_;
  const BlobTree& tree_;
  StoreTransferControl control_;
  std::optional<StoreHoldAnswer> held_;
  HttpsOpen open_;
  std::string chunks_url_;
  int rounds_ = 0;
  std::map<uint64_t, Sent> sent_;
  HttpTransfers transfers_;
};

class HttpsGetCarriage : public IStoreGetCarriage {
public:
  HttpsGetCarriage(const StoreHttpsBinding& binding, const StoreAccount& account, const BlobId& blob_id,
                   const bool signed_open, const int64_t timestamp, const StoreTransferControl& control)
      : binding_(binding),
        account_(account),
        control_(control),
        open_(account, "get", blob_id, signed_open, timestamp, binding.now_ms),
        base_host_(ReadUrl(binding.base_url).value_or(UrlParts{}).host),
        transfers_(binding.now_ms) {}

  Roe<StoreGetOpening> Open() override {
    if (auto started = StartAsk({}); !started) {
      return started.error();
    }
    while (true) {
      auto ended = NextResult(transfers_, control_);
      if (!ended) {
        return ended.error();
      }
      if (!*ended) {
        return StoreGetOpening{.cancelled = true};
      }
      auto answer = FinishAsk(**ended);
      if (!answer) {
        return answer.error();
      }
      if (!*answer) {
        continue; // asked once more with a fresh open
      }
      if (!(*answer)->first.ok()) {
        return StoreGetOpening{.outcome = (*answer)->first};
      }
      const Object& body = (*answer)->second;
      const auto byte_length = body.getNonNegInt("byte_length");
      const auto chunk_count = body.getNonNegInt("chunk_count");
      if (!byte_length || !chunk_count) {
        return Error("relay store: the get's answer does not read");
      }
      byte_length_ = *byte_length;
      chunk_count_ = *chunk_count;
      return StoreGetOpening{.byte_length = byte_length_, .chunk_count = chunk_count_};
    }
  }

  Roe<void> Ask(const uint64_t chunk) override {
    to_ask_.push_back(chunk);
    return {};
  }

  Roe<StoreGotChunk> Next() override {
    while (true) {
      if (!ready_.empty()) {
        StoreGotChunk got = std::move(ready_.front());
        ready_.pop_front();
        return got;
      }
      if (!to_ask_.empty() && !asking_) {
        std::vector<uint64_t> chunks(to_ask_.begin(), to_ask_.end());
        to_ask_.clear();
        if (auto started = StartAsk(std::move(chunks)); !started) {
          return started.error();
        }
      }
      auto ended = NextResult(transfers_, control_);
      if (!ended) {
        return ended.error();
      }
      if (!*ended) {
        return StoreGotChunk{.cancelled = true};
      }
      const HttpTransferResult& result = **ended;
      if (result.tag == kAskTag) {
        auto answer = FinishAsk(result);
        if (!answer) {
          return answer.error();
        }
        if (!*answer) {
          continue; // asked once more with a fresh open
        }
        if (!(*answer)->first.ok()) {
          return StoreGotChunk{.outcome = (*answer)->first};
        }
        if (auto started = StartReads((*answer)->second, result.ended_ms); !started) {
          return started.error();
        }
        continue;
      }
      const auto found = reads_.find(result.tag);
      if (found == reads_.end()) {
        return Error("relay store: a read names no chunk asked");
      }
      Read read = std::move(found->second);
      reads_.erase(found);
      switch (result.ended) {
        case HttpTransferResult::Ended::kFailed:
          return NoAnswer(result); // nothing answered: maybe this device's own network; try again
        case HttpTransferResult::Ended::kAddressRefused:
          return Dropped(result.tag); // the URL's own fault, every time: another source
        case HttpTransferResult::Ended::kTooLong:
          if (result.status_code == 200) {
            return Dropped(result.tag); // more than the chunk: the URL's own fault, every time
          }
          break; // a refusal, however long its page: judged below like any other
        case HttpTransferResult::Ended::kAnswered:
          break;
      }
      if (result.ended == HttpTransferResult::Ended::kAnswered && result.status_code == 200) {
        return StoreGotChunk{.chunk = result.tag,
                             .proof = std::move(read.proof),
                             .bytes = std::vector<uint8_t>(result.body.begin(), result.body.end())};
      }
      // Refused (any answer but 200): judged when the refusal came, against the time of the answer that gave the URL.
      // In the URL's last 5 s (or after) its time had passed, and it is asked for again; earlier, it is dropped and
      // the reader uses another source.
      if (result.ended_ms - read.given_ms < read.ttl_ms - kUrlLastMs) {
        return Dropped(result.tag);
      }
      if (!asked_again_.insert(result.tag).second) {
        return Error("relay store: a chunk's URL ran out of time twice");
      }
      to_ask_.push_back(result.tag);
    }
  }

private:
  struct Read {
    std::vector<std::string> proof;
    /** When the answer that gave the URL came, and the time it gave the URL. */
    int64_t given_ms = 0;
    int64_t ttl_ms = 0;
  };

  static StoreGotChunk Dropped(const uint64_t chunk) {
    return StoreGotChunk{.outcome = {.code = StoreCode::kBadChunk, .chunk = chunk}};
  }

  /** POST /v1/store/get for `chunks` (none: the length only), beside the reads in flight. */
  Roe<void> StartAsk(std::vector<uint64_t> chunks) {
    auto open = ask_retried_ ? open_.Renew() : open_.Current();
    if (!open) {
      return open.error();
    }
    std::vector<Value> numbers;
    for (const uint64_t k : chunks) {
      numbers.push_back(U64Value(k));
    }
    Object body = std::move(open.value());
    body.set("chunks", Object::array(std::move(numbers)));
    asking_ = std::move(chunks);
    transfers_.Start(HttpTransferRequest{.tag = kAskTag,
                                         .method = "POST",
                                         .url = binding_.base_url + "/v1/store/get",
                                         .body = std::make_shared<const std::string>(DumpJson(body)),
                                         .headers = WithRelayClientHeader({{"Content-Type", "application/json"}}),
                                         .restrict_to_public_https = binding_.public_only});
    return {};
  }

  /**
   * The answer to the request for URLs: a refusal's outcome, or its body; nullopt when it was refused 401 and asked
   * once more with a fresh open.
   */
  Roe<std::optional<std::pair<StoreOutcome, Object>>> FinishAsk(const HttpTransferResult& result) {
    using Answer = std::optional<std::pair<StoreOutcome, Object>>;
    if (result.ended != HttpTransferResult::Ended::kAnswered) {
      return NoAnswer(result);
    }
    if (result.status_code == 401 && !ask_retried_) {
      ask_retried_ = true;
      if (auto started = StartAsk(std::move(*asking_)); !started) {
        return started.error();
      }
      return Answer{};
    }
    ask_retried_ = false;
    asked_ = std::move(*asking_);
    asking_.reset();
    auto outcome = StoreOutcomeOfAnswer(account_.audience.get(), "get", AnswerOf(result));
    if (!outcome) {
      return outcome.error();
    }
    if (!outcome->ok()) {
      return Answer{std::pair{*outcome, Object{}}};
    }
    auto body = TryParseObject(result.body);
    const auto ttl_s = body ? body->getNonNegInt("url_ttl_s") : std::nullopt;
    if (!body || !ttl_s || *ttl_s < kUrlTtlMinS || *ttl_s > kUrlTtlMaxS) {
      return Error("relay store: the get's answer does not read");
    }
    url_ttl_ms_ = static_cast<int64_t>(*ttl_s) * 1000;
    return Answer{std::pair{StoreOutcome{}, std::move(*body)}};
  }

  /** Begins reading each URL the answer gives for the chunks asked (`given_ms`: when the answer came). */
  Roe<void> StartReads(const Object& body, const int64_t given_ms) {
    const Array* listed = body.getArray("chunks");
    if (body.getNonNegInt("byte_length") != byte_length_ || body.getNonNegInt("chunk_count") != chunk_count_ ||
        listed == nullptr) {
      return Error("relay store: the get's answer is not the blob's");
    }
    std::set<uint64_t> waiting(asked_.begin(), asked_.end());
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
      Read read{.given_ms = given_ms, .ttl_ms = url_ttl_ms_};
      for (const Value& hash : proof_json->elements) {
        const auto* text = std::get_if<std::string>(&hash);
        read.proof.push_back(text != nullptr ? *text : std::string());
      }
      const auto restrict = ReaderTakes(*url);
      if (!restrict) {
        ready_.push_back(Dropped(*chunk));
        continue;
      }
      // Nothing that names the reader: no headers, cookies or credentials; no redirect; no more than the chunk.
      transfers_.Start(
          HttpTransferRequest{.tag = *chunk,
                              .method = "GET",
                              .url = *url,
                              .max_response_bytes = static_cast<size_t>(BlobChunkSize(byte_length_, *chunk)),
                              .restrict_to_public_https = * restrict});
      reads_[*chunk] = std::move(read);
    }
    if (!waiting.empty()) {
      return Error("relay store: a get answer leaves a chunk out");
    }
    return {};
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
  StoreTransferControl control_;
  HttpsOpen open_;
  std::string base_host_;
  uint64_t byte_length_ = 0;
  uint64_t chunk_count_ = 0;
  /** The time the latest answer gave its URLs; each read keeps its own. */
  int64_t url_ttl_ms_ = 0;
  std::deque<uint64_t> to_ask_;
  /** The chunks of the request for URLs in flight, if one is. */
  std::optional<std::vector<uint64_t>> asking_;
  bool ask_retried_ = false;
  /** The chunks of the last request for URLs answered. */
  std::vector<uint64_t> asked_;
  std::deque<StoreGotChunk> ready_;
  std::map<uint64_t, Read> reads_;
  std::set<uint64_t> asked_again_;
  HttpTransfers transfers_;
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
                                              const StoreTransferControl& control) const override {
    return std::make_unique<HttpsPutCarriage>(binding_, account_, tree, held, timestamp, control);
  }

  std::unique_ptr<IStoreGetCarriage> BeginGet(const BlobId& blob_id, const bool signed_open, const int64_t timestamp,
                                              const StoreTransferControl& control) const override {
    return std::make_unique<HttpsGetCarriage>(binding_, account_, blob_id, signed_open, timestamp, control);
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
