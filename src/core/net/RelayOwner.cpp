#include "core/net/RelayOwner.h"

#include "core/error/AppError.h"
#include "core/net/RegistrationSignPayload.h"

#include "common/ValueJson.h"

#include <utility>

namespace pp::core {

using pp::common::ArrayValue;
using pp::common::ObjectValue;
using pp::common::TryParseObject;

namespace {

template <typename E>
struct Named {
  E value;
  std::string_view name;
};

template <typename E, size_t N>
std::string_view NameIn(const Named<E> (&rows)[N], const E value) {
  for (const auto& row : rows) {
    if (row.value == value) {
      return row.name;
    }
  }
  return {};
}

template <typename E, size_t N>
E ValueIn(const Named<E> (&rows)[N], const std::string_view name, const E not_known) {
  for (const auto& row : rows) {
    if (!row.name.empty() && row.name == name) {
      return row.value;
    }
  }
  return not_known;
}

constexpr Named<RelayReachAnswer> kAnswers[] = {
    {RelayReachAnswer::kNotKnown, "not_known"},     {RelayReachAnswer::kDirect, "direct"},
    {RelayReachAnswer::kPublicNode, "public_node"}, {RelayReachAnswer::kNotReachable, "not_reachable"},
    {RelayReachAnswer::kChecking, "checking"},
};
constexpr Named<RelayReachPath> kPaths[] = {
    {RelayReachPath::kUnknown, "unknown"},         {RelayReachPath::kDirect, "direct"},
    {RelayReachPath::kMapped, "mapped"},           {RelayReachPath::kRelayed, "relayed"},
    {RelayReachPath::kUnreachable, "unreachable"},
};
constexpr Named<RelayReachReason> kReasons[] = {
    {RelayReachReason::kNoRouterProtocol, "no_router_protocol"},
    {RelayReachReason::kMappingRefused, "mapping_refused"},
    {RelayReachReason::kDoubleNat, "double_nat"},
    {RelayReachReason::kCarrierNat, "carrier_nat"},
    {RelayReachReason::kNoPublicNode, "no_public_node"},
    {RelayReachReason::kProbeUnanswered, "probe_unanswered"},
    {RelayReachReason::kForwardUnverified, "forward_unverified"},
    {RelayReachReason::kNoInboundSeen, "no_inbound_seen"},
    {RelayReachReason::kBlocked, "blocked"},
    {RelayReachReason::kOutboundOnly, "outbound_only"},
};
constexpr Named<RelayReachBasis> kBases[] = {
    {RelayReachBasis::kProbed, "probed"},
    {RelayReachBasis::kConfigured, "configured"},
    {RelayReachBasis::kSeen, "seen"},
    {RelayReachBasis::kNone, "none"},
};
constexpr Named<RelayReachMapping> kMappings[] = {
    {RelayReachMapping::kUpnp, "upnp"},
    {RelayReachMapping::kNatPmp, "nat_pmp"},
    {RelayReachMapping::kPcp, "pcp"},
};
constexpr Named<RelayMemberStanding> kStandings[] = {
    {RelayMemberStanding::kOwner, "owner"},
    {RelayMemberStanding::kMember, "member"},
    {RelayMemberStanding::kRevoked, "revoked"},
};
constexpr Named<RelayRevokedWhy> kRevokedWhys[] = {
    {RelayRevokedWhy::kRemoved, "removed"},
    {RelayRevokedWhy::kPreviousOwner, "previous_owner"},
};

/** A version field: missing or below 1 refused, above 1 NewerFormat. */
Roe<void> CheckSchemaVersion(const Object& json, const std::string& what) {
  const std::optional<int64_t> version = json.getIf<int64_t>("schema_version");
  if (!version || *version < 1) {
    return Error(what + ": no schema_version");
  }
  if (*version > kRelayOwnerSchemaVersion) {
    return AppError::NewerFormat(what + " schema_version " + std::to_string(*version) + ": made by a newer relay");
  }
  return {};
}

std::optional<int64_t> Time(const Object& json, const std::string& key) {
  return json.getIf<int64_t>(key);
}

std::optional<bool> Flag(const Object& json, const std::string& key) {
  return json.getIf<bool>(key);
}

std::optional<uint64_t> Count(const Object& json, const std::string& key) {
  return json.getNonNegInt(key);
}

template <typename T>
void PutIf(Object& json, const std::string& key, const std::optional<T>& value) {
  if (value) {
    json.set(key, *value);
  }
}

void PutCount(Object& json, const std::string& key, const std::optional<uint64_t>& value) {
  if (value) {
    json.set(key, static_cast<int64_t>(*value));
  }
}

void PutName(Object& json, const std::string& key, const std::string_view name) {
  if (!name.empty()) {
    json.set(key, std::string(name));
  }
}

RelayOwnerReach ReachFromJson(const Object& json) {
  RelayOwnerReach reach;
  reach.answer = ValueIn(kAnswers, json.getString("answer").value_or(""), RelayReachAnswer::kNotKnown);
  reach.path = ValueIn(kPaths, json.getString("path").value_or(""), RelayReachPath::kUnknown);
  if (const auto reason = json.getString("reason")) {
    reach.reason = ValueIn(kReasons, *reason, RelayReachReason::kNotKnown);
  }
  reach.basis = ValueIn(kBases, json.getString("basis").value_or(""), RelayReachBasis::kNotKnown);
  if (const auto mapping = json.getString("mapping")) {
    reach.mapping = ValueIn(kMappings, *mapping, RelayReachMapping::kNotKnown);
  }
  reach.evidence_at = Time(json, "evidence_at");
  return reach;
}

Object ReachToJson(const RelayOwnerReach& reach) {
  Object json;
  PutName(json, "answer", RelayReachAnswerName(reach.answer));
  PutName(json, "path", RelayReachPathName(reach.path));
  if (reach.reason) {
    PutName(json, "reason", RelayReachReasonName(*reach.reason));
  }
  PutName(json, "basis", RelayReachBasisName(reach.basis));
  if (reach.mapping) {
    PutName(json, "mapping", RelayReachMappingName(*reach.mapping));
  }
  PutIf(json, "evidence_at", reach.evidence_at);
  return json;
}

/** `payment`: a pay-quote answer without its `schema_version` and `membership`. */
std::optional<RelayPayQuote> PaymentFromJson(const Object& json) {
  Object quote = json;
  quote.set("schema_version", int64_t{1});
  auto read = RelayPayQuoteFromJson(quote);
  if (!read) {
    return std::nullopt;
  }
  return std::move(read.value());
}

Object PaymentToJson(const RelayPayQuote& quote) {
  Object json = RelayPayQuoteToJson(quote);
  json.erase("schema_version");
  json.erase(kRelayMembershipKey);
  return json;
}

RelayOwnerMember MemberFromJson(const Object& json) {
  RelayOwnerMember member;
  member.account_id = json.getString("account_id").value_or("");
  member.standing = ValueIn(kStandings, json.getString("standing").value_or(""), RelayMemberStanding::kNotKnown);
  if (const auto why = json.getString("revoked_why")) {
    member.revoked_why = ValueIn(kRevokedWhys, *why, RelayRevokedWhy::kNotKnown);
  }
  member.registered_at = Time(json, "registered_at");
  member.expires_at = Time(json, "expires_at");
  if (const Object* payment = json.getObject("payment")) {
    member.payment = PaymentFromJson(*payment);
  }
  return member;
}

Object MemberToJson(const RelayOwnerMember& member) {
  Object json;
  json.set("account_id", member.account_id);
  PutName(json, "standing", RelayMemberStandingName(member.standing));
  if (member.revoked_why) {
    PutName(json, "revoked_why", RelayRevokedWhyName(*member.revoked_why));
  }
  PutIf(json, "registered_at", member.registered_at);
  PutIf(json, "expires_at", member.expires_at);
  if (member.payment) {
    json.set("payment", PaymentToJson(*member.payment));
  }
  return json;
}

} // namespace

std::string_view RelayReachAnswerName(const RelayReachAnswer answer) {
  return NameIn(kAnswers, answer);
}
std::string_view RelayReachPathName(const RelayReachPath path) {
  return NameIn(kPaths, path);
}
std::string_view RelayReachReasonName(const RelayReachReason reason) {
  return NameIn(kReasons, reason);
}
std::string_view RelayReachBasisName(const RelayReachBasis basis) {
  return NameIn(kBases, basis);
}
std::string_view RelayReachMappingName(const RelayReachMapping mapping) {
  return NameIn(kMappings, mapping);
}
std::string_view RelayMemberStandingName(const RelayMemberStanding standing) {
  return NameIn(kStandings, standing);
}
std::string_view RelayRevokedWhyName(const RelayRevokedWhy why) {
  return NameIn(kRevokedWhys, why);
}

Roe<RelayOwnerStatus> RelayOwnerStatusFromJson(const Object& json) {
  if (auto version = CheckSchemaVersion(json, "owner-status"); !version) {
    return version.error();
  }
  RelayOwnerStatus status;
  const auto checked_at = Time(json, "checked_at");
  if (!checked_at) {
    return Error("owner-status: no checked_at");
  }
  status.checked_at = *checked_at;
  status.version = json.getString("version");
  status.started_at = Time(json, "started_at");
  status.update_due = Flag(json, "update_due");
  status.ends_at = Time(json, "ends_at");
  if (const Object* reach = json.getObject("reach")) {
    status.reach = ReachFromJson(*reach);
  }
  if (const Object* in_use = json.getObject("in_use")) {
    status.in_use = RelayOwnerInUse{.accounts = Count(*in_use, "accounts"),
                                    .messages_held = Count(*in_use, "messages_held"),
                                    .calls_now = Count(*in_use, "calls_now"),
                                    .calls_today = Count(*in_use, "calls_today"),
                                    .relayed_bytes_today = Count(*in_use, "relayed_bytes_today")};
  }
  if (const Object* store = json.getObject("store")) {
    status.store = RelayOwnerStore{.on = Flag(*store, "on"),
                                   .full = Flag(*store, "full"),
                                   .blobs = Count(*store, "blobs"),
                                   .bytes = Count(*store, "bytes"),
                                   .budget_bytes = Count(*store, "budget_bytes")};
  }
  return status;
}

Object RelayOwnerStatusToJson(const RelayOwnerStatus& status) {
  Object json;
  json.set("schema_version", kRelayOwnerSchemaVersion);
  json.set("checked_at", status.checked_at);
  PutIf(json, "version", status.version);
  PutIf(json, "started_at", status.started_at);
  PutIf(json, "update_due", status.update_due);
  PutIf(json, "ends_at", status.ends_at);
  if (status.reach) {
    json.set("reach", ReachToJson(*status.reach));
  }
  if (status.in_use) {
    Object in_use;
    PutCount(in_use, "accounts", status.in_use->accounts);
    PutCount(in_use, "messages_held", status.in_use->messages_held);
    PutCount(in_use, "calls_now", status.in_use->calls_now);
    PutCount(in_use, "calls_today", status.in_use->calls_today);
    PutCount(in_use, "relayed_bytes_today", status.in_use->relayed_bytes_today);
    json.set("in_use", in_use);
  }
  if (status.store) {
    Object store;
    PutIf(store, "on", status.store->on);
    PutIf(store, "full", status.store->full);
    PutCount(store, "blobs", status.store->blobs);
    PutCount(store, "bytes", status.store->bytes);
    PutCount(store, "budget_bytes", status.store->budget_bytes);
    json.set("store", store);
  }
  return json;
}

Roe<RelayOwnerMembersPage> RelayOwnerMembersPageFromJson(const Object& json) {
  if (auto version = CheckSchemaVersion(json, "owner-members"); !version) {
    return version.error();
  }
  RelayOwnerMembersPage page;
  const auto checked_at = Time(json, "checked_at");
  if (!checked_at) {
    return Error("owner-members: no checked_at");
  }
  page.checked_at = *checked_at;
  if (const Array* members = json.getArray("members")) {
    for (const Value& row : members->elements) {
      const Object* member = asObject(row);
      if (member == nullptr) {
        continue;
      }
      RelayOwnerMember read = MemberFromJson(*member);
      if (!read.account_id.empty()) {
        page.members.push_back(std::move(read));
      }
    }
  }
  page.next_after = json.getString("next_after").value_or("");
  return page;
}

Object RelayOwnerMembersPageToJson(const RelayOwnerMembersPage& page) {
  Object json;
  json.set("schema_version", kRelayOwnerSchemaVersion);
  json.set("checked_at", page.checked_at);
  std::vector<Value> members;
  members.reserve(page.members.size());
  for (const RelayOwnerMember& member : page.members) {
    members.push_back(ObjectValue(MemberToJson(member)));
  }
  json.set("members", ArrayValue(std::move(members)));
  if (!page.next_after.empty()) {
    json.set("next_after", page.next_after);
  }
  return json;
}

RelayOwnerClient::RelayOwnerClient(std::shared_ptr<IRelayTransport> transport, std::shared_ptr<IRelayAudience> audience,
                                   std::string owner_account_id, RelayAuthSigner sign)
    : transport_(std::move(transport)),
      audience_(std::move(audience)),
      owner_account_id_(std::move(owner_account_id)),
      sign_(std::move(sign)) {}

Roe<Object> RelayOwnerClient::Read(const std::string_view op, const Roe<RelayAnswer>& answer) {
  if (!answer) {
    return answer.error();
  }
  if (answer->status < 200 || answer->status >= 300) {
    if (auto owner_only = RelayOwnerOnlyRefusal(answer->status, answer->body)) {
      return *owner_only;
    }
    if (auto typed = NoteRelayRefusal(audience_.get(), answer->status, answer->body)) {
      return *typed;
    }
    return Error("relay owner: " + std::string(op) + " refused (" + std::to_string(answer->status) + " " +
                 RelayRefusalCode(answer->body) + ")");
  }
  auto root = TryParseObject(answer->body);
  if (!root) {
    return Error("relay owner: the " + std::string(op) + " answer is not a JSON object");
  }
  return std::move(*root);
}

Roe<RelayOwnerStatus> RelayOwnerClient::Status(const int64_t timestamp) {
  if (transport_ == nullptr) {
    return Error("relay owner: no transport");
  }
  auto signed_call =
      SignRelayCommand(audience_.get(), sign_, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildRelayOwnerStatusSignBytes(audience, owner_account_id_, timestamp, area);
      });
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", owner_account_id_);
  PutSignedRelayCommand(body, *signed_call);
  auto root = Read(relay_op::kOwnerStatus, transport_->Call(relay_op::kOwnerStatus, body));
  if (!root) {
    return root.error();
  }
  return RelayOwnerStatusFromJson(*root);
}

Roe<RelayOwnerMembersPage> RelayOwnerClient::Members(const std::string& after, const int64_t timestamp) {
  if (transport_ == nullptr) {
    return Error("relay owner: no transport");
  }
  auto signed_call =
      SignRelayCommand(audience_.get(), sign_, timestamp, [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildRelayOwnerMembersSignBytes(audience, owner_account_id_, after, timestamp, area);
      });
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", owner_account_id_);
  body.set("after", after);
  PutSignedRelayCommand(body, *signed_call);
  auto root = Read(relay_op::kOwnerMembers, transport_->Call(relay_op::kOwnerMembers, body));
  if (!root) {
    return root.error();
  }
  return RelayOwnerMembersPageFromJson(*root);
}

} // namespace pp::core
