#include "core/net/RelayStoreTransfer.h"

#include "core/net/internal/StoreCarrier.h"

#include "core/crypto/CryptoUtil.h"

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

std::string StoreOpenHeaderValue(const Object& open) {
  const std::string text = DumpJson(open);
  return Base64UrlEncode(ByteVector(text.begin(), text.end()));
}

std::string StoreProofHeaderValue(const std::span<const BlobHash> proof) {
  std::string joined;
  for (const std::string& hash : BlobProofText(proof)) {
    joined += (joined.empty() ? "" : ".") + hash;
  }
  return joined;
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

RelayStoreTransfer::RelayStoreTransfer(std::shared_ptr<IStoreChannelOpener> opener,
                                       std::shared_ptr<IRelayAudience> audience, std::string account_id,
                                       RelayAuthSigner sign)
    : carrier_(MakeAmpStoreCarrier(std::move(opener), StoreAccount{.audience = std::move(audience),
                                                                   .account_id = std::move(account_id),
                                                                   .sign = std::move(sign)})) {}

RelayStoreTransfer::RelayStoreTransfer(StoreHttpsBinding https, std::shared_ptr<IRelayAudience> audience,
                                       std::string account_id, RelayAuthSigner sign)
    : carrier_(MakeHttpsStoreCarrier(std::move(https), StoreAccount{.audience = std::move(audience),
                                                                    .account_id = std::move(account_id),
                                                                    .sign = std::move(sign)})) {}

Roe<StorePutResult> RelayStoreTransfer::Put(const BlobTree& tree, const StoreHoldAnswer& held,
                                            IStoreChunkSource& source, const int64_t timestamp,
                                            const StoreTransferControl& control) {
  return PutWith(tree, &held, source, timestamp, control);
}

Roe<StorePutResult> RelayStoreTransfer::Put(const BlobTree& tree, IStoreChunkSource& source, const int64_t timestamp,
                                            const StoreTransferControl& control) {
  return PutWith(tree, nullptr, source, timestamp, control);
}

Roe<StorePutResult> RelayStoreTransfer::PutWith(const BlobTree& tree, const StoreHoldAnswer* held,
                                                IStoreChunkSource& source, const int64_t timestamp,
                                                const StoreTransferControl& control) {
  StorePutResult result;
  if (!tree.id().known()) {
    result.outcome.code = StoreCode::kNewerId;
    return result;
  }
  if (held != nullptr && held->state == StoreState::kComplete) {
    result.complete = true;
    return result;
  }
  const auto carriage = carrier_->BeginPut(tree, held, timestamp, control);
  uint64_t done = 0;
  uint64_t last_need_count = UINT64_MAX;
  // Each round lists up to 64 ranges; go again while chunks are still needed and the last round moved some.
  while (true) {
    if (Cancelled(control)) {
      result.cancelled = true;
      return result;
    }
    auto round = carriage->Round();
    if (!round) {
      return round.error();
    }
    if (!round->outcome.ok()) {
      result.outcome = round->outcome;
      return result;
    }
    if (round->complete) {
      result.complete = true;
      result.need_count = 0;
      return result;
    }
    if (!round->need.empty() && round->need.back().to > tree.chunk_count()) {
      return Error("relay store: the chunks needed are not the blob's");
    }
    std::deque<uint64_t> queue;
    for (const StoreChunkRange& range : round->need) {
      for (uint64_t k = range.from; k < range.to; ++k) {
        queue.push_back(k);
      }
    }
    if (queue.empty()) {
      return result; // pending with nothing listed: the relay's word stands
    }
    const uint64_t total = done + queue.size();
    std::set<uint64_t> in_flight;
    uint64_t need_count = queue.size();
    while (!queue.empty() || !in_flight.empty()) {
      if (Cancelled(control)) {
        result.cancelled = true;
        result.need_count = need_count;
        return result;
      }
      while (!queue.empty() && in_flight.size() < kStoreMaxInFlight) {
        const uint64_t k = queue.front();
        queue.pop_front();
        auto bytes = source.ReadChunk(k, BlobChunkSize(tree.byte_length(), k));
        if (!bytes) {
          return bytes.error();
        }
        if (auto sent = carriage->Send(k, tree.ProofOf(k), std::move(bytes.value())); !sent) {
          return sent.error();
        }
        in_flight.insert(k);
      }
      auto answer = carriage->Next();
      if (!answer) {
        return answer.error();
      }
      if (answer->cancelled) {
        result.cancelled = true;
        result.need_count = need_count;
        return result;
      }
      if (!answer->outcome.ok()) {
        // A refused chunk of ours (bad_chunk: the source no longer holds the bytes the tree was made of) or any
        // refusal naming no chunk ends the put; the relay keeps what it took.
        result.outcome = answer->outcome;
        result.need_count = answer->outcome.need_count.value_or(need_count);
        return result;
      }
      if (in_flight.erase(answer->chunk) == 0) {
        return Error("relay store: a put answer names no chunk in flight");
      }
      need_count = answer->need_count;
      ++done;
      if (answer->complete || need_count == 0) {
        // Every chunk is in, those whose answers are still on their way too (over HTTPS they come in any order).
        Progress(control, total, total);
        result.complete = true;
        result.need_count = 0;
        return result;
      }
      Progress(control, done, total);
    }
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
  const auto carriage = carrier_->BeginGet(blob_id, signed_open, timestamp, control);
  auto opened = carriage->Open();
  if (!opened) {
    return opened.error();
  }
  if (opened->cancelled) {
    result.cancelled = true;
    return result;
  }
  if (!opened->outcome.ok()) {
    result.outcome = opened->outcome;
    return result;
  }
  const uint64_t byte_length = opened->byte_length;
  const uint64_t chunk_count = opened->chunk_count;
  if (byte_length == 0 || chunk_count != BlobChunkCount(byte_length)) {
    return Error("relay store: the get open's answer does not read");
  }
  result.byte_length = byte_length;
  if ((options.expected_length && *options.expected_length != byte_length) ||
      (options.max_length != 0 && byte_length > options.max_length) ||
      (!result.have.empty() && result.have.size() != chunk_count)) {
    result.outcome.code = StoreCode::kWrongLength;
    return result;
  }
  result.have.resize(static_cast<size_t>(chunk_count), false);
  if (auto prepared = sink.Prepare(byte_length); !prepared) {
    return prepared.error();
  }
  std::deque<uint64_t> queue;
  for (uint64_t k = 0; k < chunk_count; ++k) {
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
      result.cancelled = true;
      return result;
    }
    while (!queue.empty() && asked.size() < kStoreMaxInFlight) {
      const uint64_t k = queue.front();
      queue.pop_front();
      if (auto sent = carriage->Ask(k); !sent) {
        return sent.error();
      }
      asked.insert(k);
    }
    auto got = carriage->Next();
    if (!got) {
      return got.error();
    }
    if (got->cancelled) {
      result.cancelled = true;
      return result;
    }
    if (!got->outcome.ok()) {
      if (got->outcome.code == StoreCode::kBlobDamaged && got->outcome.chunk && asked.erase(*got->outcome.chunk) == 1) {
        damaged = damaged ? std::min(*damaged, *got->outcome.chunk) : *got->outcome.chunk; // the others are served
        continue;
      }
      result.outcome = got->outcome; // kBadChunk with a chunk: this source dropped it, use another
      return result;
    }
    if (asked.erase(got->chunk) == 0) {
      return Error("relay store: a get answer names no chunk asked");
    }
    const auto proof = ReadBlobProof(got->proof);
    if (!proof || CheckBlobChunk(blob_id, byte_length, got->chunk, got->bytes, *proof) != BlobChunkCheck::kOk) {
      result.outcome = {.code = StoreCode::kBadChunk, .chunk = got->chunk}; // ends the transfer: another source next
      return result;
    }
    if (auto written = sink.WriteChunk(got->chunk, got->bytes); !written) {
      return written.error();
    }
    result.have[static_cast<size_t>(got->chunk)] = true;
    ++done;
    Progress(control, done, total);
  }
  if (damaged) {
    result.outcome = {.code = StoreCode::kBlobDamaged, .chunk = *damaged};
  }
  return result;
}

} // namespace pp::core
