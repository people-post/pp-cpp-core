// The store's bytes on Amp: `/pp/relay-store/1.0.0`, one channel per transfer (STORE.md § The bytes).

#include "core/net/internal/StoreCarrier.h"

#include "common/ValueJson.h"

#include <utility>

namespace pp::core {

namespace {

std::vector<uint8_t> JsonBytes(const Object& object) {
  const std::string text = DumpJson(object);
  return std::vector<uint8_t>(text.begin(), text.end());
}

/** A relay's answer frame `{status, code?, body}`. */
struct Answer {
  long status = 0;
  std::string code;
  Object body;
  bool ok() const { return status >= 200 && status < 300; }
};

std::optional<Answer> ReadAnswer(const std::vector<uint8_t>& message) {
  const auto root = TryParseObject(std::string(message.begin(), message.end()));
  if (!root) {
    return std::nullopt;
  }
  const auto status = root->getIf<int64_t>("status");
  const Object* body = root->getObject("body");
  if (!status || body == nullptr) {
    return std::nullopt;
  }
  return Answer{.status = static_cast<long>(*status), .code = root->getString("code").value_or(""), .body = *body};
}

/** A refusal's outcome, or the error for one that is not the store's (the audience hears the codes it acts on). */
Roe<StoreOutcome> RefusalOf(IRelayAudience* audience, const Answer& answer) {
  Object frame;
  frame.set("code", answer.code);
  frame.set("body", answer.body);
  const std::string text = DumpJson(frame);
  if (answer.code == kRelayUpgradeRequiredCode || answer.code == kUnsupportedSignVersionCode) {
    (void)NoteRelayRefusal(audience, answer.status, text);
  }
  if (auto outcome = StoreOutcomeOfRefusal(answer.code, answer.body)) {
    return *outcome;
  }
  if (auto typed = NoteRelayRefusal(audience, answer.status, text)) {
    return *typed;
  }
  return Error("relay store: the transfer was refused (" + std::to_string(answer.status) + " " + answer.code + ")");
}

/** One transfer's channel: opened with the open, closed when the transfer (or its round) ends. */
class AmpChannel {
public:
  AmpChannel(const std::shared_ptr<IStoreChannelOpener>& opener, const StoreAccount& account,
             const StoreTransferControl& control)
      : opener_(opener), account_(account), timeout_(control.timeout) {}
  ~AmpChannel() { Close(); }
  AmpChannel(const AmpChannel&) = delete;
  AmpChannel& operator=(const AmpChannel&) = delete;

  /** Opens a channel and sends the open; the open's outcome and its answer's body. */
  Roe<std::pair<StoreOutcome, Object>> Open(const std::string_view op, const BlobId& blob_id, const bool signed_open,
                                            const int64_t timestamp) {
    Close();
    if (opener_ == nullptr) {
      return Error("relay store: no channel opener");
    }
    auto body = StoreOpenBody(account_, op, blob_id, signed_open, timestamp);
    if (!body) {
      return body.error();
    }
    auto opened = opener_->Open();
    if (!opened) {
      return opened.error();
    }
    if (opened->relayed || opened->channel == nullptr) {
      return std::pair{StoreOutcome{.code = StoreCode::kStoreUnavailable, .reason = StoreUnavailableReason::kRelayed},
                       Object{}};
    }
    channel_ = std::move(opened->channel);
    if (auto sent = channel_->Send(JsonBytes(StoreOpenFrame(op, *body))); !sent) {
      return sent.error();
    }
    auto answer = Receive("the open's answer");
    if (!answer) {
      return answer.error();
    }
    if (!answer->ok()) {
      auto refused = RefusalOf(account_.audience.get(), *answer);
      Close();
      if (!refused) {
        return refused.error();
      }
      return std::pair{*refused, Object{}};
    }
    return std::pair{StoreOutcome{}, std::move(answer->body)};
  }

  Roe<void> Send(const std::span<const uint8_t> message) {
    if (channel_ == nullptr) {
      return Error("relay store: no channel");
    }
    return channel_->Send(message);
  }

  Roe<std::vector<uint8_t>> ReceiveBytes() {
    if (channel_ == nullptr) {
      return Error("relay store: no channel");
    }
    return channel_->Receive(timeout_);
  }

  /** The next answer frame; `what` names it in the error when it does not read. */
  Roe<Answer> Receive(const std::string_view what) {
    auto message = ReceiveBytes();
    if (!message) {
      return message.error();
    }
    auto answer = ReadAnswer(*message);
    if (!answer) {
      Close();
      return Error("relay store: " + std::string(what) + " does not read");
    }
    return std::move(*answer);
  }

  /** A refusal answer's outcome; the error (channel closed) for one that is not the store's. */
  Roe<StoreOutcome> Refusal(const Answer& answer) {
    auto refused = RefusalOf(account_.audience.get(), answer);
    if (!refused) {
      Close();
    }
    return refused;
  }

  void Close() {
    if (channel_ != nullptr) {
      channel_->Close();
      channel_.reset();
    }
  }

private:
  std::shared_ptr<IStoreChannelOpener> opener_;
  const StoreAccount& account_;
  std::chrono::milliseconds timeout_;
  std::unique_ptr<IStoreChannel> channel_;
};

class AmpPutCarriage : public IStorePutCarriage {
public:
  AmpPutCarriage(const std::shared_ptr<IStoreChannelOpener>& opener, const StoreAccount& account, const BlobTree& tree,
                 const int64_t timestamp, const StoreTransferControl& control)
      : channel_(opener, account, control), tree_(tree), timestamp_(timestamp) {}

  Roe<StorePutRound> Round() override {
    auto opened = channel_.Open("put", tree_.id(), true, timestamp_);
    if (!opened) {
      return opened.error();
    }
    StorePutRound round{.outcome = opened->first};
    if (!round.outcome.ok()) {
      return round;
    }
    const Object& body = opened->second;
    if (body.getString("state").value_or("") == StoreStateName(StoreState::kComplete)) {
      round.complete = true;
      return round;
    }
    const auto byte_length = body.getNonNegInt("byte_length");
    const auto chunk_count = body.getNonNegInt("chunk_count");
    const Array* need_json = body.getArray("need");
    auto need = need_json != nullptr ? StoreNeedFromJson(*need_json) : std::nullopt;
    if (!byte_length || *byte_length != tree_.byte_length() || !chunk_count || *chunk_count != tree_.chunk_count() ||
        !need) {
      channel_.Close();
      return Error("relay store: the put open's answer does not match the blob");
    }
    round.need = std::move(*need);
    return round;
  }

  Roe<void> Send(const uint64_t chunk, const std::span<const BlobHash> proof, std::vector<uint8_t> bytes) override {
    if (auto sent = channel_.Send(JsonBytes(StoreChunkHeader(chunk, proof))); !sent) {
      return sent.error();
    }
    return channel_.Send(bytes);
  }

  Roe<StorePutAnswer> Next() override {
    auto answer = channel_.Receive("a put answer");
    if (!answer) {
      return answer.error();
    }
    if (!answer->ok()) {
      auto refused = channel_.Refusal(*answer);
      if (!refused) {
        return refused.error();
      }
      channel_.Close();
      return StorePutAnswer{.outcome = *refused};
    }
    const auto chunk = answer->body.getNonNegInt("chunk");
    const auto need_count = answer->body.getNonNegInt("need_count");
    if (!chunk || !need_count) {
      channel_.Close();
      return Error("relay store: a put answer names no chunk in flight");
    }
    return StorePutAnswer{
        .chunk = *chunk,
        .need_count = *need_count,
        .complete = answer->body.getString("state").value_or("") == StoreStateName(StoreState::kComplete)};
  }

private:
  AmpChannel channel_;
  const BlobTree& tree_;
  int64_t timestamp_ = 0;
};

class AmpGetCarriage : public IStoreGetCarriage {
public:
  AmpGetCarriage(const std::shared_ptr<IStoreChannelOpener>& opener, const StoreAccount& account, const BlobId& blob_id,
                 const bool signed_open, const int64_t timestamp, const StoreTransferControl& control)
      : channel_(opener, account, control), blob_id_(blob_id), signed_open_(signed_open), timestamp_(timestamp) {}

  Roe<StoreGetOpening> Open() override {
    auto opened = channel_.Open("get", blob_id_, signed_open_, timestamp_);
    if (!opened) {
      return opened.error();
    }
    StoreGetOpening opening{.outcome = opened->first};
    if (!opening.outcome.ok()) {
      return opening;
    }
    const auto byte_length = opened->second.getNonNegInt("byte_length");
    const auto chunk_count = opened->second.getNonNegInt("chunk_count");
    if (!byte_length || !chunk_count) {
      channel_.Close();
      return Error("relay store: the get open's answer does not read");
    }
    opening.byte_length = *byte_length;
    opening.chunk_count = *chunk_count;
    return opening;
  }

  Roe<void> Ask(const uint64_t chunk) override { return channel_.Send(JsonBytes(StoreChunkAsk(chunk))); }

  Roe<StoreGotChunk> Next() override {
    auto answer = channel_.Receive("a get answer");
    if (!answer) {
      return answer.error();
    }
    if (!answer->ok()) {
      auto refused = channel_.Refusal(*answer);
      if (!refused) {
        return refused.error();
      }
      if (refused->code != StoreCode::kBlobDamaged) {
        channel_.Close();
      }
      return StoreGotChunk{.outcome = *refused};
    }
    const auto chunk = answer->body.getNonNegInt("chunk");
    const Array* proof_json = answer->body.getArray("proof");
    if (!chunk || proof_json == nullptr) {
      channel_.Close();
      return Error("relay store: a get answer names no chunk asked");
    }
    StoreGotChunk got{.chunk = *chunk};
    for (const Value& element : proof_json->elements) {
      const auto* text = std::get_if<std::string>(&element);
      got.proof.push_back(text != nullptr ? *text : std::string());
    }
    auto bytes = channel_.ReceiveBytes();
    if (!bytes) {
      return bytes.error();
    }
    got.bytes = std::move(bytes.value());
    return got;
  }

private:
  AmpChannel channel_;
  BlobId blob_id_;
  bool signed_open_ = false;
  int64_t timestamp_ = 0;
};

class AmpStoreCarrier : public StoreCarrier {
public:
  AmpStoreCarrier(std::shared_ptr<IStoreChannelOpener> opener, StoreAccount account)
      : opener_(std::move(opener)), account_(std::move(account)) {}

  std::unique_ptr<IStorePutCarriage> BeginPut(const BlobTree& tree, const StoreHoldAnswer* /*held*/,
                                              const int64_t timestamp,
                                              const StoreTransferControl& control) const override {
    return std::make_unique<AmpPutCarriage>(opener_, account_, tree, timestamp, control);
  }

  std::unique_ptr<IStoreGetCarriage> BeginGet(const BlobId& blob_id, const bool signed_open, const int64_t timestamp,
                                              const StoreTransferControl& control) const override {
    return std::make_unique<AmpGetCarriage>(opener_, account_, blob_id, signed_open, timestamp, control);
  }

private:
  std::shared_ptr<IStoreChannelOpener> opener_;
  StoreAccount account_;
};

} // namespace

Roe<Object> StoreOpenBody(const StoreAccount& account, const std::string_view op, const BlobId& blob_id,
                          const bool signed_open, const int64_t timestamp) {
  Object body;
  if (!signed_open) {
    body.set("blob_id", blob_id.ToString());
    return body;
  }
  const bool put = op == "put";
  auto signed_call = SignRelayCommand(
      account.audience.get(), account.sign, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
        return put ? BuildStorePutSignBytes(audience, account.account_id, blob_id, timestamp, area)
                   : BuildStoreGetSignBytes(audience, account.account_id, blob_id, timestamp, area);
      });
  if (!signed_call) {
    return signed_call.error();
  }
  body.set("account_id", account.account_id);
  body.set("blob_id", blob_id.ToString());
  PutSignedRelayCommand(body, *signed_call);
  return body;
}

std::shared_ptr<const StoreCarrier> MakeAmpStoreCarrier(std::shared_ptr<IStoreChannelOpener> opener,
                                                        StoreAccount account) {
  return std::make_shared<AmpStoreCarrier>(std::move(opener), std::move(account));
}

} // namespace pp::core
