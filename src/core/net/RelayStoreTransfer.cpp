#include "core/net/RelayStoreTransfer.h"

#include "common/ValueJson.h"

#include <algorithm>
#include <deque>
#include <fstream>
#include <map>
#include <set>
#include <system_error>
#include <utility>

namespace pp::core {

namespace {

Value U64Value(const uint64_t v) {
  return Value(static_cast<int64_t>(v));
}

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

bool Cancelled(const StoreTransferControl& control) {
  return control.cancelled && control.cancelled();
}

void Progress(const StoreTransferControl& control, const uint64_t done, const uint64_t total) {
  if (control.progress) {
    control.progress(done, total);
  }
}

} // namespace

Object StoreOpenFrame(const std::string_view op, const Object& body) {
  Object frame;
  frame.set("op", std::string(op));
  frame.set("body", body);
  return frame;
}

Object StoreChunkHeader(const uint64_t chunk, const std::span<const BlobHash> proof) {
  std::vector<Value> hashes;
  for (std::string& text : BlobProofText(proof)) {
    hashes.emplace_back(std::move(text));
  }
  Object header;
  header.set("chunk", U64Value(chunk));
  header.set("proof", Object::array(std::move(hashes)));
  return header;
}

Object StoreChunkAsk(const uint64_t chunk) {
  Object ask;
  ask.set("chunk", U64Value(chunk));
  return ask;
}

Object StoreAnswerFrame(const long status, const std::string_view code, const Object& body) {
  Object frame;
  frame.set("status", static_cast<int64_t>(status));
  if (!code.empty()) {
    frame.set("code", std::string(code));
  }
  frame.set("body", body);
  return frame;
}

Roe<std::vector<uint8_t>> FileChunkSource::ReadChunk(const uint64_t index, const uint64_t size) {
  std::ifstream in(path_, std::ios::binary);
  if (!in) {
    return Error("relay store: cannot open " + path_.string());
  }
  in.seekg(static_cast<std::streamoff>(index * kBlobChunkBytes));
  std::vector<uint8_t> bytes(static_cast<size_t>(size));
  in.read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(size));
  if (static_cast<uint64_t>(in.gcount()) != size) {
    return Error("relay store: " + path_.string() + " is shorter than its blob");
  }
  return bytes;
}

Roe<void> FileChunkSink::Prepare(const uint64_t byte_length) {
  std::error_code ec;
  if (!std::filesystem::exists(path_, ec)) {
    std::ofstream create(path_, std::ios::binary);
    if (!create) {
      return Error("relay store: cannot create " + path_.string());
    }
  }
  std::filesystem::resize_file(path_, byte_length, ec);
  if (ec) {
    return Error("relay store: cannot size " + path_.string() + ": " + ec.message());
  }
  return {};
}

Roe<void> FileChunkSink::WriteChunk(const uint64_t index, const std::span<const uint8_t> bytes) {
  std::fstream out(path_, std::ios::binary | std::ios::in | std::ios::out);
  if (!out) {
    return Error("relay store: cannot open " + path_.string());
  }
  out.seekp(static_cast<std::streamoff>(index * kBlobChunkBytes));
  out.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
  out.flush();
  if (!out) {
    return Error("relay store: cannot write " + path_.string());
  }
  return {};
}

Roe<BlobTree> BlobTreeOfFile(const std::filesystem::path& path, const std::function<bool()>& cancelled) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return Error("relay store: cannot open " + path.string());
  }
  BlobIdBuilder builder;
  std::vector<uint8_t> buffer(static_cast<size_t>(kBlobChunkBytes));
  while (in) {
    if (cancelled && cancelled()) {
      return Error("relay store: cancelled");
    }
    in.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
    builder.Update(std::span<const uint8_t>(buffer).first(static_cast<size_t>(in.gcount())));
  }
  if (in.bad()) {
    return Error("relay store: cannot read " + path.string());
  }
  return builder.Finish();
}

bool StoreGetResult::complete() const {
  return outcome.ok() && !have.empty() && std::all_of(have.begin(), have.end(), [](bool b) { return b; });
}

struct RelayStoreTransfer::Opened {
  StoreOutcome outcome;
  Object body;
  std::unique_ptr<IStoreChannel> channel;
};

RelayStoreTransfer::RelayStoreTransfer(std::shared_ptr<IStoreChannelOpener> opener,
                                       std::shared_ptr<IRelayAudience> audience, std::string account_id,
                                       RelayAuthSigner sign)
    : opener_(std::move(opener)),
      audience_(std::move(audience)),
      account_id_(std::move(account_id)),
      sign_(std::move(sign)) {}

Roe<RelayStoreTransfer::Opened> RelayStoreTransfer::OpenFor(const std::string_view op, const BlobId& blob_id,
                                                            const bool signed_open, const int64_t timestamp,
                                                            const StoreTransferControl& control) {
  if (opener_ == nullptr) {
    return Error("relay store: no channel opener");
  }
  Object body;
  if (signed_open) {
    const bool put = op == "put";
    auto signed_call =
        SignRelayCommand(audience_.get(), sign_, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
          return put ? BuildStorePutSignBytes(audience, account_id_, blob_id, timestamp, area)
                     : BuildStoreGetSignBytes(audience, account_id_, blob_id, timestamp, area);
        });
    if (!signed_call) {
      return signed_call.error();
    }
    body.set("account_id", account_id_);
    body.set("blob_id", blob_id.ToString());
    PutSignedRelayCommand(body, *signed_call);
  } else {
    body.set("blob_id", blob_id.ToString());
  }
  auto opened = opener_->Open();
  if (!opened) {
    return opened.error();
  }
  Opened out;
  if (opened->relayed || opened->channel == nullptr) {
    out.outcome = {.code = StoreCode::kStoreUnavailable, .reason = StoreUnavailableReason::kRelayed};
    return out;
  }
  out.channel = std::move(opened->channel);
  if (auto sent = out.channel->Send(JsonBytes(StoreOpenFrame(op, body))); !sent) {
    return sent.error();
  }
  auto message = out.channel->Receive(control.timeout);
  if (!message) {
    return message.error();
  }
  const auto answer = ReadAnswer(*message);
  if (!answer) {
    return Error("relay store: the open's answer does not read");
  }
  if (!answer->ok()) {
    auto refused = RefusalOf(audience_.get(), *answer);
    if (!refused) {
      return refused.error();
    }
    out.outcome = *refused;
    out.channel->Close();
    out.channel.reset();
    return out;
  }
  out.body = answer->body;
  return out;
}

Roe<StorePutResult> RelayStoreTransfer::Put(const BlobTree& tree, IStoreChunkSource& source, const int64_t timestamp,
                                            const StoreTransferControl& control) {
  StorePutResult result;
  if (!tree.id().known()) {
    result.outcome.code = StoreCode::kNewerId;
    return result;
  }
  uint64_t done = 0;
  uint64_t last_need_count = UINT64_MAX;
  // Each open answers up to 64 ranges; open again while chunks are still needed and the last round moved some.
  while (true) {
    if (Cancelled(control)) {
      result.cancelled = true;
      return result;
    }
    auto opened = OpenFor("put", tree.id(), true, timestamp, control);
    if (!opened) {
      return opened.error();
    }
    if (!opened->outcome.ok()) {
      result.outcome = opened->outcome;
      return result;
    }
    const Object& body = opened->body;
    if (body.getString("state").value_or("") == StoreStateName(StoreState::kComplete)) {
      result.complete = true;
      result.need_count = 0;
      return result;
    }
    const auto byte_length = body.getNonNegInt("byte_length");
    const auto chunk_count = body.getNonNegInt("chunk_count");
    const Array* need_json = body.getArray("need");
    const auto need = need_json != nullptr ? StoreNeedFromJson(*need_json) : std::nullopt;
    if (!byte_length || *byte_length != tree.byte_length() || !chunk_count || *chunk_count != tree.chunk_count() ||
        !need || (!need->empty() && need->back().to > tree.chunk_count())) {
      return Error("relay store: the put open's answer does not match the blob");
    }
    std::deque<uint64_t> queue;
    for (const StoreChunkRange& range : *need) {
      for (uint64_t k = range.from; k < range.to; ++k) {
        queue.push_back(k);
      }
    }
    if (queue.empty()) {
      return result; // pending with nothing listed: the relay's word stands
    }
    const uint64_t total = done + queue.size();
    IStoreChannel& channel = *opened->channel;
    std::set<uint64_t> in_flight;
    uint64_t need_count = queue.size();
    while (!queue.empty() || !in_flight.empty()) {
      if (Cancelled(control)) {
        channel.Close();
        result.cancelled = true;
        result.need_count = need_count;
        return result;
      }
      while (!queue.empty() && in_flight.size() < kStoreMaxInFlight) {
        const uint64_t k = queue.front();
        queue.pop_front();
        auto bytes = source.ReadChunk(k, BlobChunkSize(tree.byte_length(), k));
        if (!bytes) {
          channel.Close();
          return bytes.error();
        }
        if (auto sent = channel.Send(JsonBytes(StoreChunkHeader(k, tree.ProofOf(k)))); !sent) {
          return sent.error();
        }
        if (auto sent = channel.Send(*bytes); !sent) {
          return sent.error();
        }
        in_flight.insert(k);
      }
      auto message = channel.Receive(control.timeout);
      if (!message) {
        return message.error();
      }
      const auto answer = ReadAnswer(*message);
      if (!answer) {
        channel.Close();
        return Error("relay store: a put answer does not read");
      }
      if (!answer->ok()) {
        auto refused = RefusalOf(audience_.get(), *answer);
        if (!refused) {
          channel.Close();
          return refused.error();
        }
        // A refused chunk of ours (bad_chunk: the source no longer holds the bytes the tree was made of) or any
        // refusal naming no chunk ends the put; the relay keeps what it took.
        channel.Close();
        result.outcome = *refused;
        result.need_count = refused->need_count.value_or(need_count);
        return result;
      }
      const auto chunk = answer->body.getNonNegInt("chunk");
      const auto m = answer->body.getNonNegInt("need_count");
      if (!chunk || !m || in_flight.erase(*chunk) == 0) {
        channel.Close();
        return Error("relay store: a put answer names no chunk in flight");
      }
      need_count = *m;
      ++done;
      Progress(control, done, total);
      if (answer->body.getString("state").value_or("") == StoreStateName(StoreState::kComplete) || need_count == 0) {
        channel.Close();
        result.complete = true;
        result.need_count = 0;
        return result;
      }
    }
    channel.Close();
    result.need_count = need_count;
    if (need_count >= last_need_count) {
      return result; // a round that left no fewer missing than the last: stop rather than loop
    }
    last_need_count = need_count;
  }
}

Roe<StoreGetResult> RelayStoreTransfer::Get(const BlobId& blob_id, IStoreChunkSink& sink, const bool signed_open,
                                            const int64_t timestamp, const StoreGetOptions& options,
                                            const StoreTransferControl& control) {
  StoreGetResult result;
  result.have = options.have;
  if (!blob_id.known()) {
    result.outcome.code = blob_id.empty() ? StoreCode::kInvalidRequest : StoreCode::kNewerId;
    return result;
  }
  if (Cancelled(control)) {
    result.cancelled = true;
    return result;
  }
  auto opened = OpenFor("get", blob_id, signed_open, timestamp, control);
  if (!opened) {
    return opened.error();
  }
  if (!opened->outcome.ok()) {
    result.outcome = opened->outcome;
    return result;
  }
  IStoreChannel& channel = *opened->channel;
  const auto byte_length = opened->body.getNonNegInt("byte_length");
  const auto chunk_count = opened->body.getNonNegInt("chunk_count");
  if (!byte_length || *byte_length == 0 || !chunk_count || *chunk_count != BlobChunkCount(*byte_length)) {
    channel.Close();
    return Error("relay store: the get open's answer does not read");
  }
  result.byte_length = *byte_length;
  if ((options.expected_length && *options.expected_length != *byte_length) ||
      (options.max_length != 0 && *byte_length > options.max_length) ||
      (!result.have.empty() && result.have.size() != *chunk_count)) {
    channel.Close();
    result.outcome.code = StoreCode::kWrongLength;
    return result;
  }
  result.have.resize(static_cast<size_t>(*chunk_count), false);
  if (auto prepared = sink.Prepare(*byte_length); !prepared) {
    channel.Close();
    return prepared.error();
  }
  std::deque<uint64_t> queue;
  for (uint64_t k = 0; k < *chunk_count; ++k) {
    if (!result.have[k]) {
      queue.push_back(k);
    }
  }
  const uint64_t total = queue.size();
  uint64_t done = 0;
  std::set<uint64_t> asked;
  std::optional<uint64_t> damaged;
  while (!queue.empty() || !asked.empty()) {
    if (Cancelled(control)) {
      channel.Close();
      result.cancelled = true;
      return result;
    }
    while (!queue.empty() && asked.size() < kStoreMaxInFlight) {
      const uint64_t k = queue.front();
      queue.pop_front();
      if (auto sent = channel.Send(JsonBytes(StoreChunkAsk(k))); !sent) {
        return sent.error();
      }
      asked.insert(k);
    }
    auto message = channel.Receive(control.timeout);
    if (!message) {
      return message.error();
    }
    const auto answer = ReadAnswer(*message);
    if (!answer) {
      channel.Close();
      return Error("relay store: a get answer does not read");
    }
    if (!answer->ok()) {
      auto refused = RefusalOf(audience_.get(), *answer);
      if (!refused) {
        channel.Close();
        return refused.error();
      }
      if (refused->code == StoreCode::kBlobDamaged && refused->chunk && asked.erase(*refused->chunk) == 1) {
        damaged = damaged ? std::min(*damaged, *refused->chunk) : *refused->chunk; // the others are still served
        continue;
      }
      channel.Close();
      result.outcome = *refused;
      return result;
    }
    const auto chunk = answer->body.getNonNegInt("chunk");
    const Array* proof_json = answer->body.getArray("proof");
    if (!chunk || proof_json == nullptr || asked.erase(*chunk) == 0) {
      channel.Close();
      return Error("relay store: a get answer names no chunk asked");
    }
    std::vector<std::string> proof_text;
    for (const Value& element : proof_json->elements) {
      const auto* text = std::get_if<std::string>(&element);
      proof_text.push_back(text != nullptr ? *text : std::string());
    }
    auto bytes = channel.Receive(control.timeout);
    if (!bytes) {
      return bytes.error();
    }
    const auto proof = ReadBlobProof(proof_text);
    if (!proof || CheckBlobChunk(blob_id, *byte_length, *chunk, *bytes, *proof) != BlobChunkCheck::kOk) {
      channel.Close(); // a chunk that fails ends the transfer: another source next
      result.outcome = {.code = StoreCode::kBadChunk, .chunk = *chunk};
      return result;
    }
    if (auto written = sink.WriteChunk(*chunk, *bytes); !written) {
      channel.Close();
      return written.error();
    }
    result.have[static_cast<size_t>(*chunk)] = true;
    ++done;
    Progress(control, done, total);
  }
  channel.Close();
  if (damaged) {
    result.outcome = {.code = StoreCode::kBlobDamaged, .chunk = *damaged};
  }
  return result;
}

} // namespace pp::core
