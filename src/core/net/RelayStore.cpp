#include "core/net/RelayStore.h"

#include "core/net/internal/StoreCarrier.h"

#include "common/ValueJson.h"

#include <utility>

namespace pp::core {

namespace {

bool IsOk(const RelayAnswer& answer) {
  return answer.status >= 200 && answer.status < 300;
}

Error Refused(std::string_view call, const RelayAnswer& answer) {
  return Error("relay store: " + std::string(call) + " refused (" + std::to_string(answer.status) + " " +
               RelayRefusalCode(answer.body) + ")");
}

std::optional<uint64_t> NonNegValue(const Value& value) {
  if (const auto* i = std::get_if<int64_t>(&value)) {
    return *i >= 0 ? std::optional<uint64_t>(static_cast<uint64_t>(*i)) : std::nullopt;
  }
  if (const auto* u = std::get_if<uint64_t>(&value)) {
    return *u;
  }
  return std::nullopt;
}

Value U64Value(const uint64_t v) {
  return Value(static_cast<int64_t>(v));
}

} // namespace

std::string_view StoreStateName(const StoreState state) {
  switch (state) {
    case StoreState::kPending:
      return "pending";
    case StoreState::kComplete:
      return "complete";
    case StoreState::kDamaged:
      return "damaged";
    case StoreState::kWithheld:
      return "withheld";
  }
  return "";
}

std::optional<StoreState> StoreStateOf(const std::string_view name) {
  for (const StoreState state :
       {StoreState::kPending, StoreState::kComplete, StoreState::kDamaged, StoreState::kWithheld}) {
    if (StoreStateName(state) == name) {
      return state;
    }
  }
  return std::nullopt;
}

std::string_view StoreReadName(const StoreRead read) {
  return read == StoreRead::kAnyone ? "anyone" : "accounts";
}

std::optional<StoreRead> StoreReadOf(const std::string_view name) {
  if (name == "accounts") {
    return StoreRead::kAccounts;
  }
  if (name == "anyone") {
    return StoreRead::kAnyone;
  }
  return std::nullopt;
}

std::string_view StoreUnavailableReasonName(const StoreUnavailableReason reason) {
  switch (reason) {
    case StoreUnavailableReason::kRelayed:
      return "relayed";
    case StoreUnavailableReason::kFull:
      return "full";
    case StoreUnavailableReason::kDisk:
      return "disk";
    case StoreUnavailableReason::kOff:
      return "off";
    case StoreUnavailableReason::kNotServed:
      return "not_served";
    case StoreUnavailableReason::kNone:
    case StoreUnavailableReason::kOther:
      break;
  }
  return "";
}

Value StoreNeedToJson(const std::vector<StoreChunkRange>& need) {
  std::vector<Value> ranges;
  ranges.reserve(need.size());
  for (const StoreChunkRange& range : need) {
    ranges.push_back(Object::array({U64Value(range.from), U64Value(range.to)}));
  }
  return Object::array(std::move(ranges));
}

std::optional<std::vector<StoreChunkRange>> StoreNeedFromJson(const Array& json) {
  std::vector<StoreChunkRange> need;
  uint64_t floor = 0;
  for (const Value& element : json.elements) {
    const Array* pair = asArray(element);
    if (pair == nullptr || pair->elements.size() != 2) {
      return std::nullopt;
    }
    const auto from = NonNegValue(pair->elements[0]);
    const auto to = NonNegValue(pair->elements[1]);
    if (!from || !to || *from >= *to || *from < floor) {
      return std::nullopt;
    }
    floor = *to;
    need.push_back({.from = *from, .to = *to});
  }
  return need;
}

Object StoreHoldAnswerToJson(const StoreHoldAnswer& answer) {
  Object json;
  json.set("state", std::string(StoreStateName(answer.state)));
  json.set("until", answer.until);
  json.set("read", std::string(StoreReadName(answer.read)));
  json.set("chunk_count", U64Value(answer.chunk_count));
  if (answer.state == StoreState::kPending) {
    json.set("need", StoreNeedToJson(answer.need));
  }
  return json;
}

Roe<StoreHoldAnswer> StoreHoldAnswerFromJson(const Object& json) {
  const auto state = StoreStateOf(json.getString("state").value_or(""));
  const auto until = json.getIf<int64_t>("until");
  const auto read = StoreReadOf(json.getString("read").value_or(""));
  const auto chunk_count = json.getNonNegInt("chunk_count");
  if (!state || !until || *until < 0 || !read || !chunk_count || *chunk_count == 0) {
    return Error("relay store: the hold answer's fields are malformed");
  }
  StoreHoldAnswer answer{.state = *state, .until = *until, .read = *read, .chunk_count = *chunk_count};
  if (const Array* need = json.getArray("need")) {
    auto ranges = StoreNeedFromJson(*need);
    if (!ranges || ranges->size() > kStoreMaxNeedRanges || (!ranges->empty() && ranges->back().to > *chunk_count)) {
      return Error("relay store: the hold answer's need is malformed");
    }
    answer.need = std::move(*ranges);
  }
  return answer;
}

Object StoreUsageToJson(const StoreUsage& usage) {
  Object json;
  json.set("bytes_held", U64Value(usage.bytes_held));
  json.set("quota_bytes", U64Value(usage.quota_bytes));
  json.set("holds", U64Value(usage.holds));
  json.set("max_blob_bytes", U64Value(usage.max_blob_bytes));
  json.set("max_hold_s", U64Value(usage.max_hold_s));
  json.set("max_pending", U64Value(usage.max_pending));
  json.set("pending_s", U64Value(usage.pending_s));
  json.set("read_bytes_per_day", U64Value(usage.read_bytes_per_day));
  json.set("read_bytes_today", U64Value(usage.read_bytes_today));
  json.set("grace_s", U64Value(usage.grace_s));
  json.set("standing", usage.standing);
  if (usage.grace_until != 0) {
    json.set("grace_until", usage.grace_until);
  }
  json.set("anyone_allowed", usage.anyone_allowed);
  if (usage.ends_at != 0) {
    json.set("ends_at", usage.ends_at);
  }
  json.set("serving", usage.serving);
  if (!usage.why_not.empty()) {
    json.set("why_not", usage.why_not);
  }
  json.set("reach", usage.reach);
  json.set("reach_checked_at", usage.reach_checked_at);
  return json;
}

Roe<StoreUsage> StoreUsageFromJson(const Object& json) {
  StoreUsage usage;
  bool ok = true;
  const auto u64 = [&](const char* key, uint64_t& out) {
    const auto v = json.getNonNegInt(key);
    ok = ok && v.has_value();
    out = v.value_or(0);
  };
  const auto i64 = [&](const char* key, int64_t& out, bool required) {
    if (!json.contains(key) && !required) {
      return;
    }
    const auto v = json.getIf<int64_t>(key);
    ok = ok && v.has_value() && *v >= 0;
    out = v.value_or(0);
  };
  u64("bytes_held", usage.bytes_held);
  u64("quota_bytes", usage.quota_bytes);
  u64("holds", usage.holds);
  u64("max_blob_bytes", usage.max_blob_bytes);
  u64("max_hold_s", usage.max_hold_s);
  u64("max_pending", usage.max_pending);
  u64("pending_s", usage.pending_s);
  u64("read_bytes_per_day", usage.read_bytes_per_day);
  u64("read_bytes_today", usage.read_bytes_today);
  u64("grace_s", usage.grace_s);
  i64("grace_until", usage.grace_until, false);
  i64("ends_at", usage.ends_at, false);
  i64("reach_checked_at", usage.reach_checked_at, false);
  usage.standing = json.getString("standing").value_or("");
  usage.why_not = json.getString("why_not").value_or("");
  usage.reach = json.getString("reach").value_or("unknown");
  const auto anyone = json.getIf<bool>("anyone_allowed");
  const auto serving = json.getIf<bool>("serving");
  if (!ok || usage.standing.empty() || !anyone || !serving) {
    return Error("relay store: the usage is malformed");
  }
  usage.anyone_allowed = *anyone;
  usage.serving = *serving;
  return usage;
}

Object StoreListPageToJson(const StoreListPage& page) {
  std::vector<Value> rows;
  rows.reserve(page.holds.size());
  for (const StoreHoldRow& row : page.holds) {
    Object json;
    json.set("blob_id", row.blob_id.ToString());
    json.set("byte_length", U64Value(row.byte_length));
    json.set("until", row.until);
    json.set("read", std::string(StoreReadName(row.read)));
    json.set("state", std::string(StoreStateName(row.state)));
    if (row.need_count) {
      json.set("need_count", U64Value(*row.need_count));
    }
    rows.push_back(ObjectValue(std::move(json)));
  }
  Object json;
  json.set("holds", Object::array(std::move(rows)));
  if (!page.next.empty()) {
    json.set("next", page.next);
  }
  json.set("usage", StoreUsageToJson(page.usage));
  return json;
}

Roe<StoreListPage> StoreListPageFromJson(const Object& json) {
  const Array* holds = json.getArray("holds");
  const Object* usage_json = json.getObject("usage");
  if (holds == nullptr || usage_json == nullptr) {
    return Error("relay store: the list answer has no holds or usage");
  }
  StoreListPage page;
  for (const Value& element : holds->elements) {
    const Object* row = asObject(element);
    if (row == nullptr) {
      return Error("relay store: a list row is not an object");
    }
    const auto blob_id = BlobId::Parse(row->getString("blob_id").value_or(""));
    const auto byte_length = row->getNonNegInt("byte_length");
    const auto until = row->getIf<int64_t>("until");
    const auto read = StoreReadOf(row->getString("read").value_or(""));
    const auto state = StoreStateOf(row->getString("state").value_or(""));
    if (!blob_id || !byte_length || !until || *until < 0 || !read || !state) {
      return Error("relay store: a list row is malformed");
    }
    StoreHoldRow out{.blob_id = *blob_id, .byte_length = *byte_length, .until = *until, .read = *read, .state = *state};
    if (row->contains("need_count")) {
      out.need_count = row->getNonNegInt("need_count");
      if (!out.need_count) {
        return Error("relay store: a list row's need_count is malformed");
      }
    }
    page.holds.push_back(std::move(out));
  }
  page.next = json.getString("next").value_or("");
  auto usage = StoreUsageFromJson(*usage_json);
  if (!usage) {
    return usage.error();
  }
  page.usage = std::move(usage.value());
  return page;
}

std::optional<StoreOutcome> StoreOutcomeOfRefusal(const std::string_view code, const Object& body) {
  StoreOutcome outcome;
  if (const auto chunk = body.getNonNegInt("chunk")) {
    outcome.chunk = *chunk;
  }
  if (code == kStoreUnavailableCode) {
    outcome.code = StoreCode::kStoreUnavailable;
    const std::string reason = body.getString("reason").value_or("");
    outcome.reason = StoreUnavailableReason::kOther;
    for (const StoreUnavailableReason known : {StoreUnavailableReason::kRelayed, StoreUnavailableReason::kFull,
                                               StoreUnavailableReason::kDisk, StoreUnavailableReason::kOff}) {
      if (StoreUnavailableReasonName(known) == reason) {
        outcome.reason = known;
      }
    }
  } else if (code == kBlobNotFoundCode) {
    outcome.code = StoreCode::kBlobNotFound;
  } else if (code == kBlobTooLargeCode) {
    outcome.code = StoreCode::kBlobTooLarge;
  } else if (code == kQuotaExceededCode) {
    outcome.code = StoreCode::kQuotaExceeded;
    if (const Object* usage = body.getObject("usage")) {
      if (auto read = StoreUsageFromJson(*usage)) {
        outcome.usage = std::move(read.value());
      }
    }
  } else if (code == kPendingLimitCode) {
    outcome.code = StoreCode::kPendingLimit;
  } else if (code == kReadOnlyCode) {
    outcome.code = StoreCode::kReadOnly;
  } else if (code == kNotOfferedCode) {
    outcome.code = StoreCode::kNotOffered;
    if (const Object* usage = body.getObject("usage")) {
      if (auto read = StoreUsageFromJson(*usage)) {
        outcome.usage = std::move(read.value());
      }
    }
  } else if (code == kBadChunkCode) {
    outcome.code = StoreCode::kBadChunk;
    outcome.need_count = body.getNonNegInt("need_count");
  } else if (code == kBlobDamagedCode) {
    outcome.code = StoreCode::kBlobDamaged;
  } else if (code == kReadLimitCode) {
    outcome.code = StoreCode::kReadLimit;
    outcome.retry_at = body.getIf<int64_t>("retry_at").value_or(0);
  } else if (code == kBlobWithheldCode) {
    outcome.code = StoreCode::kBlobWithheld;
  } else if (code == kRelayUpgradeRequiredCode || code == kUnsupportedSignVersionCode) {
    outcome.code = StoreCode::kRelayUpgradeRequired;
  } else if (code == "invalid_request") {
    outcome.code = StoreCode::kInvalidRequest;
  } else {
    return std::nullopt;
  }
  return outcome;
}

RelayStoreClient::RelayStoreClient(std::shared_ptr<IRelayTransport> transport, std::shared_ptr<IRelayAudience> audience,
                                   std::string account_id, RelayAuthSigner sign)
    : transport_(std::move(transport)),
      audience_(std::move(audience)),
      account_id_(std::move(account_id)),
      sign_(std::move(sign)) {}

Roe<StoreOutcome> StoreOutcomeOfAnswer(IRelayAudience* audience, const std::string_view call,
                                       const RelayAnswer& answer) {
  if (IsOk(answer)) {
    return StoreOutcome{};
  }
  const std::string code = RelayRefusalCode(answer.body);
  if (code == kRelayUpgradeRequiredCode || code == kUnsupportedSignVersionCode) {
    (void)NoteRelayRefusal(audience, answer.status, answer.body); // the audience hears it
  }
  const Object body = TryParseObject(answer.body).value_or(Object{});
  if (auto outcome = StoreOutcomeOfRefusal(code, body)) {
    return *outcome;
  }
  if (auto typed = NoteRelayRefusal(audience, answer.status, answer.body)) {
    return *typed;
  }
  if (answer.status == 404) {
    return StoreOutcome{.code = StoreCode::kStoreUnavailable, .reason = StoreUnavailableReason::kNotServed};
  }
  return Refused(call, answer);
}

Roe<StoreOutcome> RelayStoreClient::OutcomeOf(const std::string_view op, const RelayAnswer& answer) {
  return StoreOutcomeOfAnswer(audience_.get(), op, answer);
}

Roe<StoreResult<StoreHoldAnswer>> RelayStoreClient::Hold(const BlobId& blob_id, const uint64_t byte_length,
                                                         const int64_t until, const StoreRead read,
                                                         const int64_t timestamp) {
  if (transport_ == nullptr) {
    return Error("relay store: no transport");
  }
  if (!blob_id.known()) {
    return StoreResult<StoreHoldAnswer>{
        .outcome = {.code = blob_id.empty() ? StoreCode::kInvalidRequest : StoreCode::kNewerId}};
  }
  auto signed_call =
      SignRelayCommand(audience_.get(), sign_, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildStoreHoldSignBytes(audience, account_id_, blob_id, byte_length, until, read, timestamp, area);
      });
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", account_id_);
  body.set("blob_id", blob_id.ToString());
  body.set("byte_length", U64Value(byte_length));
  body.set("until", until);
  body.set("read", std::string(StoreReadName(read)));
  PutSignedRelayCommand(body, *signed_call);
  const auto answer = transport_->Call(relay_op::kStoreHold, body);
  if (!answer) {
    return answer.error();
  }
  auto outcome = OutcomeOf(relay_op::kStoreHold, *answer);
  if (!outcome) {
    return outcome.error();
  }
  StoreResult<StoreHoldAnswer> result{.outcome = *outcome};
  if (outcome->ok()) {
    const auto root = TryParseObject(answer->body);
    if (!root) {
      return Error("relay store: the hold answer is not a JSON object");
    }
    auto hold = StoreHoldAnswerFromJson(*root);
    if (!hold) {
      return hold.error();
    }
    result.answer = std::move(hold.value());
  }
  return result;
}

Roe<StoreOutcome> RelayStoreClient::Release(const BlobId& blob_id, const int64_t timestamp) {
  if (transport_ == nullptr) {
    return Error("relay store: no transport");
  }
  if (blob_id.empty()) {
    return StoreOutcome{.code = StoreCode::kInvalidRequest};
  }
  auto signed_call =
      SignRelayCommand(audience_.get(), sign_, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildStoreReleaseSignBytes(audience, account_id_, blob_id, timestamp, area);
      });
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", account_id_);
  body.set("blob_id", blob_id.ToString());
  PutSignedRelayCommand(body, *signed_call);
  const auto answer = transport_->Call(relay_op::kStoreRelease, body);
  if (!answer) {
    return answer.error();
  }
  return OutcomeOf(relay_op::kStoreRelease, *answer);
}

Roe<StoreResult<StoreListPage>> RelayStoreClient::List(const std::string& after, const uint64_t limit,
                                                       const int64_t timestamp) {
  if (transport_ == nullptr) {
    return Error("relay store: no transport");
  }
  if (limit == 0 || limit > kStoreListMaxLimit) {
    return Error("relay store: a list asks for 1 to 500 rows");
  }
  auto signed_call =
      SignRelayCommand(audience_.get(), sign_, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildStoreListSignBytes(audience, account_id_, after, limit, timestamp, area);
      });
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", account_id_);
  body.set("after", after);
  body.set("limit", U64Value(limit));
  PutSignedRelayCommand(body, *signed_call);
  const auto answer = transport_->Call(relay_op::kStoreList, body);
  if (!answer) {
    return answer.error();
  }
  auto outcome = OutcomeOf(relay_op::kStoreList, *answer);
  if (!outcome) {
    return outcome.error();
  }
  StoreResult<StoreListPage> result{.outcome = *outcome};
  if (outcome->ok()) {
    const auto root = TryParseObject(answer->body);
    if (!root) {
      return Error("relay store: the list answer is not a JSON object");
    }
    auto page = StoreListPageFromJson(*root);
    if (!page) {
      return page.error();
    }
    result.answer = std::move(page.value());
  }
  return result;
}

Roe<void> RelayStoreClient::Report(const BlobId& blob_id, const std::string& reason) {
  if (transport_ == nullptr) {
    return Error("relay store: no transport");
  }
  Object body;
  body.set("blob_id", blob_id.ToString());
  body.set("reason", reason);
  const auto answer = transport_->Call(relay_op::kStoreReport, body);
  if (!answer) {
    return answer.error();
  }
  if (!IsOk(*answer)) {
    return Refused(relay_op::kStoreReport, *answer);
  }
  return {};
}

} // namespace pp::core
