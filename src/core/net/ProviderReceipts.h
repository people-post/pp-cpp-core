#pragma once

#include "core/net/RelayAudience.h"
#include "core/net/RelayTransport.h"
#include "core/net/certificate/ProviderReceipt.h"

#include "common/Error.h"
#include "common/ValueJson.h"

#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/** One provider's receipt as the app keeps it. */
struct HeldReceipt {
  ProviderReceipt receipt;
  /** The registrar it came from, as the app names it (an origin, a node relay's key): where it is renewed. */
  std::string registrar;
  /**
   * Not asked again before this (Unix ms; 0: ask when due): the registrar could not sign (`registrar_unavailable`), or
   * the receipt replaced one with the same end (capped by the registration's paid time): kUnmovedRetryMs later.
   * Load takes it at most a day from now.
   */
  int64_t retry_at_ms = 0;

  bool operator==(const HeldReceipt&) const = default;
};

/** Where a registrar's calls go: its transport and the audience they are signed for, held through the call. */
struct ProviderRegistrar {
  std::shared_ptr<IRelayTransport> transport;
  std::shared_ptr<IRelayAudience> audience;
};

/**
 * The account's provider receipts, the client side (pp-specs PROVIDER_RECEIPT.md, node-services NS016): an account
 * registers once per provider, and the receipt the registrar answers is what every service of that provider admits it
 * by. This keeps the newest receipt per provider (from register/finish, or a renewal), renews one with two days left at
 * the registrar it came from (`receipt`), and drops one that ended: expired, or refused by its provider
 * (`receipt_revoked`: the provider's services go, Ports::revoked). A registrar that cannot sign now
 * (`registrar_unavailable`) keeps the current receipt and is asked again after its `retry_after_s` (a day at most).
 * A receipt kept with the same end as the one it replaces (a renewal or a registration its paid time caps) is asked
 * again after kUnmovedRetryMs, not at every sweep (pp-specs NODE_RELAY_RECORDS.md § Membership).
 *
 * The receipt is verified here only for a caller that holds the provider's authority (Keep's third form): its
 * provider's services check it (they hold the provider's keys). This checks that it names this account, is in force,
 * and, where the caller says which provider its registrar serves (and on every renewal), names that provider. A
 * registrar that answers none (PROVIDER_RECEIPT.md § The transition) leaves nothing to keep: that provider is still
 * option C.
 *
 * Kept in the profile (`provider_receipts.json`, schema 1). Any thread; a renewal's call runs outside the lock.
 */
class ProviderReceipts {
public:
  struct Ports {
    /** Our Account ID ("": none yet: nothing is kept or renewed). */
    std::function<std::string()> account_id;
    /** Signs with our account key (the renewal is the account's call). */
    RelayAuthSigner sign;
    /** The registrar the app names `registrar` (none: not reachable now; asked again at the next sweep). */
    std::function<std::optional<ProviderRegistrar>(const std::string& registrar)> registrar;
    /** `provider` revoked this account: its services go (as an ended invite). */
    std::function<void(const std::string& provider)> revoked;
    /** Unix ms; none: the wall clock. */
    std::function<int64_t()> now_ms;
  };

  ProviderReceipts(std::string profile_data_dir, Ports ports);

  /** Reads the kept receipts (none kept, or a file not readable: none). A newer app's file is kept and not written. */
  void Load();

  /**
   * Keeps the receipt `json` (register/finish's `receipt`, RegistrationResult::receipt) that `registrar` answered:
   * refused when it does not parse, names another account, or has ended; a held one of the same provider issued later
   * stays. It does not know which provider `registrar` serves: prefer the forms below.
   */
  Roe<void> Keep(const Object& json, const std::string& registrar);
  /** As Keep, for the registrar of `provider` (an Account ID): a receipt naming another provider is refused. */
  Roe<void> Keep(const Object& json, const std::string& registrar, const std::string& provider);
  /**
   * As Keep, for a caller that holds the provider's authority (its key, its relays' certificates): the receipt must
   * name `authority.provider` and verify as its services verify it (ReceiveProviderReceipt), else it is refused.
   */
  Roe<void> Keep(const Object& json, const std::string& registrar, const ProviderAuthority& authority);
  /** `provider`'s receipt for `service`, when one in force covers it: what a service's call carries. */
  std::optional<ProviderReceipt> For(const std::string& provider, std::string_view service) const;
  std::vector<HeldReceipt> Held() const;

  /** Renews every receipt due (two days left, its registrar not waiting) and drops those that ended. */
  void Sweep();
  /**
   * Renews `provider`'s receipt now (a service answered `receipt_expired`, `invalid_receipt` or `receipt_required`). An
   * answer naming another provider is refused, and the held receipt stays.
   */
  Roe<void> Renew(const std::string& provider);
  /**
   * A service of `provider` refused our receipt with `code`: `receipt_revoked` drops it (Ports::revoked); the others
   * that a renewal answers (`receipt_expired`, `invalid_receipt`, `receipt_required`) renew it.
   */
  void OnRefused(const std::string& provider, std::string_view code);

  /** A registrar that answers `registrar_unavailable` with no `retry_after_s` is asked again after this. */
  static constexpr int64_t kDefaultRetryMs = 60LL * 60 * 1000;
  /** A receipt whose end did not move is asked again after this, not at every sweep. */
  static constexpr int64_t kUnmovedRetryMs = kUnmovedEndRetryMs;
  /** The most receipts kept (one per provider). */
  static constexpr size_t kMaxProviders = 64;

private:
  int64_t Now() const;
  /** Keeps `receipt` (parsed) from `registrar`: the account, bounds and newest-per-provider rules of Keep. */
  Roe<void> KeepReceipt(ProviderReceipt receipt, const std::string& registrar);
  /** Drops `provider`'s receipt; returns whether one was held. */
  bool Drop(const std::string& provider);
  Roe<void> SaveLocked() const;

  std::string profile_data_dir_;
  Ports ports_;
  mutable std::mutex mu_;
  std::vector<HeldReceipt> held_;
  bool newer_file_ = false;
};

/** The file's text for `held` (and back): tests and the store. */
std::string ProviderReceiptsToJson(const std::vector<HeldReceipt>& held);
std::optional<std::vector<HeldReceipt>> ProviderReceiptsFromJson(const std::string& text);

} // namespace pp::core
