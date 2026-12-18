#include "core/net/certificate/RelayLimits.h"

#include <limits>

namespace pp::core {

namespace {

pp::common::Value U64Value(const uint64_t v) {
  return pp::common::Value(static_cast<int64_t>(v));
}

} // namespace

Object RelayLimitsToJson(const RelayLimits& limits) {
  Object mailbox;
  mailbox.set("retention_days", static_cast<int64_t>(limits.mailbox.retention_days));
  mailbox.set("max_records", U64Value(limits.mailbox.max_records));
  mailbox.set("max_bytes", U64Value(limits.mailbox.max_bytes));
  Object json;
  json.set("grace_s", U64Value(limits.grace_s));
  json.set("mailbox", mailbox);
  if (limits.store) {
    const RelayStoreLimits& s = *limits.store;
    Object store;
    store.set("quota_bytes", U64Value(s.quota_bytes));
    store.set("max_blob_bytes", U64Value(s.max_blob_bytes));
    store.set("max_hold_s", U64Value(s.max_hold_s));
    store.set("max_pending", U64Value(s.max_pending));
    store.set("pending_s", U64Value(s.pending_s));
    store.set("read_bytes_per_day", U64Value(s.read_bytes_per_day));
    store.set("anyone_by", s.anyone_by);
    json.set("store", store);
  }
  return json;
}

Roe<RelayLimits> RelayLimitsFromJson(const Object& json) {
  const Object* mailbox = json.getObject("mailbox");
  const auto grace_s = json.getNonNegInt("grace_s");
  if (mailbox == nullptr || !grace_s) {
    return Error("relay limits: no grace_s or mailbox");
  }
  const auto retention_days = mailbox->getNonNegInt("retention_days");
  const auto max_records = mailbox->getNonNegInt("max_records");
  const auto max_bytes = mailbox->getNonNegInt("max_bytes");
  if (!retention_days || *retention_days > std::numeric_limits<uint32_t>::max() || !max_records || !max_bytes) {
    return Error("relay limits: the mailbox's limits are malformed");
  }
  RelayLimits limits{.grace_s = *grace_s,
                     .mailbox = {.retention_days = static_cast<uint32_t>(*retention_days),
                                 .max_records = *max_records,
                                 .max_bytes = *max_bytes}};
  if (const Object* store = json.getObject("store")) {
    RelayStoreLimits s;
    bool ok = true;
    const auto u64 = [&](const char* key, uint64_t& out) {
      const auto v = store->getNonNegInt(key);
      ok = ok && v.has_value();
      out = v.value_or(0);
    };
    u64("quota_bytes", s.quota_bytes);
    u64("max_blob_bytes", s.max_blob_bytes);
    u64("max_hold_s", s.max_hold_s);
    u64("max_pending", s.max_pending);
    u64("pending_s", s.pending_s);
    u64("read_bytes_per_day", s.read_bytes_per_day);
    s.anyone_by = store->getString("anyone_by").value_or("");
    if (!ok || (s.anyone_by != "nobody" && s.anyone_by != "owner" && s.anyone_by != "accounts")) {
      return Error("relay limits: the store's limits are malformed");
    }
    limits.store = std::move(s);
  }
  return limits;
}

bool RelayOfferWithin(const RelayOffer& offer, const RelayMailboxLimits& enforced) {
  return offer.retention_days <= enforced.retention_days && offer.max_records <= enforced.max_records &&
         offer.max_bytes <= enforced.max_bytes;
}

} // namespace pp::core
