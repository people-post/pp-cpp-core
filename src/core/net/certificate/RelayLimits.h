#pragma once

#include "core/net/certificate/NodeRelayRecords.h"

#include "common/Error.h"
#include "common/Value.h"

#include <cstdint>
#include <optional>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/** The mailbox's limits, the three an offer promises (NODE_RELAY_RECORDS.md § Offer). */
struct RelayMailboxLimits {
  uint32_t retention_days = 0;
  uint64_t max_records = 0;
  uint64_t max_bytes = 0;
  bool operator==(const RelayMailboxLimits&) const = default;
};

/** The store's limits, with the names and units of `store-list`'s `usage` (STORE.md § Limits). */
struct RelayStoreLimits {
  uint64_t quota_bytes = 0;
  uint64_t max_blob_bytes = 0;
  /** 0: no limit. */
  uint64_t max_hold_s = 0;
  uint64_t max_pending = 0;
  uint64_t pending_s = 0;
  /** 0: no limit. */
  uint64_t read_bytes_per_day = 0;
  /** Who may choose `anyone`: `nobody`, `owner` or `accounts`. */
  std::string anyone_by = "nobody";
  bool operator==(const RelayStoreLimits&) const = default;
};

/**
 * What a relay enforces now (NODE_RELAY_RECORDS.md § What the relay says of itself): its grace period, its mailbox's
 * limits, and its store's while the store is on. The relay's word, unsigned: in `offers`' answer, and in `offer-set`'s
 * refusal of an offer that promises more.
 *
 *   { "grace_s", "mailbox": { "retention_days", "max_records", "max_bytes" }, "store"?: { "quota_bytes",
 *     "max_blob_bytes", "max_hold_s", "max_pending", "pending_s", "read_bytes_per_day", "anyone_by" } }
 */
struct RelayLimits {
  uint64_t grace_s = 0;
  RelayMailboxLimits mailbox;
  std::optional<RelayStoreLimits> store;
  bool operator==(const RelayLimits&) const = default;
};

Object RelayLimitsToJson(const RelayLimits& limits);
/** Refused: a field missing or not a non-negative integer, a `retention_days` past u32, an unknown `anyone_by`. */
Roe<RelayLimits> RelayLimitsFromJson(const Object& json);

/** `offer` promises no more than `enforced`: its retention, records and bytes each at most the relay's. */
bool RelayOfferWithin(const RelayOffer& offer, const RelayMailboxLimits& enforced);

} // namespace pp::core
