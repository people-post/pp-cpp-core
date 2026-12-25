#pragma once

#include "core/net/OrgBackendClients.h"
#include "core/net/OurRelaysStore.h"
#include "core/net/certificate/ProviderReceipt.h"
#include "core/people/IdentityStore.h"
#include "common/Module.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * When a registration a relay answered lost (`not_registered` / `registration_expired` on a signed call while we held
 * it) is made again: at once, or — lost again within kMaxMs of the last loss — after a backoff from kFirstMs doubling
 * to kMaxMs. Not thread-safe (its owner locks).
 */
struct RegistrationLossBackoff {
  static constexpr int64_t kFirstMs = 60 * 1000;
  static constexpr int64_t kMaxMs = 30 * 60 * 1000;

  int64_t lost_at_ms = 0;
  int64_t backoff_ms = 0;

  /** Lost at `now_ms`: when to register again. */
  int64_t Lost(int64_t now_ms) {
    const bool again_soon = lost_at_ms > 0 && now_ms - lost_at_ms < kMaxMs;
    backoff_ms = !again_soon ? 0 : (backoff_ms == 0 ? kFirstMs : std::min(backoff_ms * 2, kMaxMs));
    lost_at_ms = now_ms;
    return now_ms + backoff_ms;
  }
};

/**
 * Our account on our other relays (each one the person claimed or added): the account registers on each with its card,
 * whether or not its preferred relay holds a registration (an account whose own node is its only relay is registered
 * there) — and again when the card changes, when that
 * registration nears its expiry (14 days, as the preferred one), or after a failure (a backoff from kFirstRetryMs
 * doubling to kMaxRetryMs; once a day, kRefusedRetryMs, after a refusal asking again will not change). What a relay
 * answered is reported (SetOnResult: the owner keeps it, OurRelaysStore) and given back at the next start
 * (Relay::last): a relay that holds a registration for our current card is not asked again. The preferred relay's
 * registration stays the identity's (RegistrationClient.h); the identity takes only the backend LLM key the org's relay
 * answers with, when that relay is another of ours. Thread-safe; RunDue blocks (HTTP).
 */
class RelayRegistrationsWorkflow : public Module {
public:
  static constexpr int64_t kFirstRetryMs = 60 * 1000;
  static constexpr int64_t kMaxRetryMs = 30 * 60 * 1000;
  /**
   * After a permanent refusal (IsPermanentRelayRefusal: that relay needs a newer app, is older than this app, or
   * answers to another identity): asked again once a day, not on the backoff.
   */
  static constexpr int64_t kRefusedRetryMs = 24 * 60 * 60 * 1000;
  /**
   * A registration whose end did not move (the relay's paid time caps it) is due again for its end only this long
   * after, not at every run (pp-specs NODE_RELAY_RECORDS.md § Membership). A newer card still goes at once.
   */
  static constexpr int64_t kUnmovedRetryMs = kUnmovedEndRetryMs;

  struct Relay {
    std::string origin;
    std::shared_ptr<IRegistrationClient> client;
    /** What it answered last (kept across restarts); a relay already known here keeps what it answered since. */
    RelayRegistrationRecord last;
  };

  explicit RelayRegistrationsWorkflow(IdentityStore& identity);

  /** Our relays other than the preferred one. A relay still listed keeps what it answered. */
  void SetRelays(std::vector<Relay> relays);
  /** What register/finish carries: our account card (WithAccountCard). */
  void SetCard(std::function<RegistrationPublishOpts()> card) { card_ = std::move(card); }
  /** Every answer (registered or failed), to keep. Called on RunDue's thread. */
  void SetOnResult(std::function<void(const std::string& origin, const RelayRegistrationRecord& record)> on_result) {
    on_result_ = std::move(on_result);
  }
  /** A relay took our registration (its push binding may go now). Called on RunDue's thread. */
  void SetOnRegistered(std::function<void(const std::string& origin)> on_registered) {
    on_registered_ = std::move(on_registered);
  }
  /**
   * A relay that took our registration answered a provider receipt (register/finish's `receipt`, pp-specs
   * PROVIDER_RECEIPT.md): ProviderReceipts keeps it. Called on RunDue's thread, before SetOnRegistered's.
   */
  void SetOnReceipt(std::function<void(const std::string& origin, const Object& receipt)> on_receipt) {
    on_receipt_ = std::move(on_receipt);
  }

  /**
   * Tests only: the clock of the retries and backoffs. A `now_ms` given to Due / RunDue / Lost is the wall clock (a
   * registration's expiry); the waits between tries are measured on this one, which never jumps when the wall clock
   * is set and counts time asleep (util::MonotonicNowMs by default).
   */
  void SetMonotonicClockForTest(std::function<int64_t()> clock) { mono_clock_ = std::move(clock); }
  /** The relays due a registration at `now_ms` (none while there is no account). */
  std::vector<std::string> Due(int64_t now_ms);
  /** Registers on every relay due (one run at a time: a second call meanwhile does nothing). */
  void RunDue(int64_t now_ms);
  /**
   * A signed call to that relay answered `not_registered` / `registration_expired` while it held our registration: it
   * is lost and due now; lost again within kMaxRetryMs of the last loss, due after a backoff (kFirstRetryMs doubling to
   * kMaxRetryMs). Nothing for a relay not ours, not registered here, or leaving. True when it was marked lost.
   */
  bool Lost(const std::string& origin, int64_t now_ms);
  /** Due now, its backoff and any unmoved-end pause forgotten (the person accepted its new identity, or paid). */
  void MakeDue(const std::string& origin);
  /** That relay holds our registration (this run). */
  bool Registered(const std::string& origin) const;
  /** Our relays (other than the preferred) that hold our registration. */
  std::vector<std::string> RegisteredOrigins() const;
  /** The registration id that relay last answered (kept across restarts); empty: none known. */
  std::string RegistrationId(const std::string& origin) const;
  /** Removes our registration from each relay (profile reset); best effort, as on the preferred. As Revoke. */
  void RevokeAll();
  /**
   * Removes our registration from that relay of ours (it leaves the list; with it its push bindings), by the
   * registration id it answered (none kept: RevokeRegistrationWithIdentity renews first). Blocks. The relay is leaving
   * from the call on: not due again, not Registered, and what a registration in flight there answers is dropped (not
   * reported, its push not bound); the revoke waits for a RunDue in progress, so it comes after.
   */
  Roe<void> Revoke(const std::string& origin);
  /**
   * A relay Revoke left stays ours after all (the list change it was for did not go through): no longer leaving, and
   * due now (registered on again, its push with it).
   */
  void Rejoin(const std::string& origin);
  /**
   * The profile closes: from now on nothing is due, RunDue and the revokes do nothing (and touch neither the identity
   * nor the hooks), and once this returns no run or revoke is in progress (it waits for one).
   */
  void Close();

private:
  struct State {
    Relay relay;
    bool registered = false;
    std::string expires_at;
    int64_t card_issued_at = 0;
    std::string registration_id;
    int64_t next_try_ms = 0;
    int64_t backoff_ms = 0;
    /**
     * The last registration did not move the end (the relay's paid time caps it): nearing that end makes it due again
     * only from this time on (MonoNow, kUnmovedRetryMs later), not at every run. 0: not capped. Not kept across a
     * restart (one registration then finds it again).
     */
    int64_t unmoved_retry_ms = 0;
    /** When a lost registration is made again (Lost). */
    RegistrationLossBackoff loss;
    /** Revoked (it leaves our list): nothing more is asked or kept there. */
    bool leaving = false;
  };

  /** `now_ms` (wall) for the stored expiry, `mono_ms` (MonoNow) for the retry time. */
  static bool DueLocked(const State& state, int64_t now_ms, int64_t mono_ms, int64_t card_issued_at);
  /** The clock of the retries and backoffs (next_try_ms, the loss backoff): util::MonotonicNowMs unless a test set one. */
  int64_t MonoNow() const;
  void Register(const Relay& relay, const std::string& nickname, const RegistrationPublishOpts& publish,
                int64_t now_ms);
  /**
   * A relay took the registration: the identity keeps the account as held (account_held) and, when the org's relay
   * answered with one, the backend LLM key. One write, none when nothing changed.
   */
  void KeepOnIdentity(const RegistrationResult& result);

  IdentityStore& identity_;
  std::function<RegistrationPublishOpts()> card_;
  std::function<void(const std::string&)> on_registered_;
  std::function<void(const std::string&, const Object&)> on_receipt_;
  std::function<void(const std::string&, const RelayRegistrationRecord&)> on_result_;
  mutable std::mutex mutex_;
  std::vector<State> states_;
  /** Held by a RunDue for its whole run (a second one skips); a revoke and Close wait for it. */
  std::mutex run_mutex_;
  std::atomic<bool> closed_{false};
  /** Under mutex_ for writes before use; a test's (SetMonotonicClockForTest), else util::MonotonicNowMs. */
  std::function<int64_t()> mono_clock_;
};

} // namespace pp::core
