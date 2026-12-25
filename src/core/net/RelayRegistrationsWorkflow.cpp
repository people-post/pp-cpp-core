#include "core/net/RelayRegistrationsWorkflow.h"

#include "common/Utilities.h"

#include "core/net/RegistrationClient.h"
#include "core/base/Iso8601.h"
#include "core/net/RelayAudience.h"
#include "core/net/certificate/RelayOrigins.h"
#include "core/people/RegistrationStatus.h"
#include "common/LogText.h"

#include <algorithm>
#include <utility>

namespace pp::core {

namespace {

int64_t CardIssuedAt(const RegistrationPublishOpts& publish) {
  return publish.account_card ? publish.account_card->getIf<int64_t>("issued_at").value_or(0) : 0;
}

/** That relay's registration nears its end (or has none): the preferred relay's rule (ShouldRenewRegistration). */
bool NearsItsEnd(const std::string& expires_at, const int64_t now_ms) {
  LocalIdentity probe;
  probe.registered = true;
  probe.registration_expires_at = expires_at;
  return ShouldRenewRegistration(probe, now_ms);
}

/** `after` is not a later end than `before` (both read). */
bool EndDidNotMove(const std::string& before, const std::string& after) {
  const auto from = ParseIso8601UnixMs(before);
  const auto to = ParseIso8601UnixMs(after);
  return from && to && *to <= *from;
}

} // namespace

RelayRegistrationsWorkflow::RelayRegistrationsWorkflow(IdentityStore& identity) : identity_(identity) {
  redirectLogger("RelayRegistrations");
}

void RelayRegistrationsWorkflow::SetRelays(std::vector<Relay> relays) {
  std::lock_guard lock(mutex_);
  std::vector<State> next;
  for (Relay& relay : relays) {
    if (!relay.client || relay.origin.empty()) {
      continue;
    }
    State state;
    const auto known = std::find_if(states_.begin(), states_.end(),
                                    [&relay](const State& s) { return s.relay.origin == relay.origin; });
    if (known != states_.end()) {
      state = *known;
    } else if (relay.last.state == RelayRegistrationRecord::State::Registered) {
      state.registered = true; // as it answered before this start: due again for a newer card or near its end
      state.expires_at = relay.last.expires_at;
      state.card_issued_at = relay.last.card_issued_at;
      state.registration_id = relay.last.registration_id;
    }
    state.relay = std::move(relay);
    next.push_back(std::move(state));
  }
  states_ = std::move(next);
}

int64_t RelayRegistrationsWorkflow::MonoNow() const {
  return mono_clock_ ? mono_clock_() : util::MonotonicNowMs();
}

bool RelayRegistrationsWorkflow::DueLocked(const State& state, const int64_t now_ms, const int64_t mono_ms,
                                           const int64_t card_issued_at) {
  if (state.leaving || mono_ms < state.next_try_ms) {
    return false;
  }
  const bool end_due = NearsItsEnd(state.expires_at, now_ms) && mono_ms >= state.unmoved_retry_ms;
  return !state.registered || end_due || (card_issued_at > 0 && card_issued_at != state.card_issued_at);
}

std::vector<std::string> RelayRegistrationsWorkflow::Due(const int64_t now_ms) {
  if (closed_.load(std::memory_order_acquire)) {
    return {};
  }
  auto identity = identity_.Get();
  // Our relays are the person's own act (claimed or added): each takes our registration whether or not the preferred
  // relay holds one, so an account whose own node is its only relay is registered there.
  if (!identity || identity->account_id.empty()) {
    return {};
  }
  const int64_t card_issued_at = card_ ? CardIssuedAt(card_()) : 0;
  const int64_t mono_ms = MonoNow();
  std::lock_guard lock(mutex_);
  std::vector<std::string> due;
  for (const State& state : states_) {
    if (DueLocked(state, now_ms, mono_ms, card_issued_at)) {
      due.push_back(state.relay.origin);
    }
  }
  return due;
}

void RelayRegistrationsWorkflow::RunDue(const int64_t now_ms) {
  const std::unique_lock running(run_mutex_, std::try_to_lock);
  if (!running.owns_lock() || closed_.load(std::memory_order_acquire)) {
    return;
  }
  const std::vector<std::string> due = Due(now_ms);
  if (due.empty()) {
    return;
  }
  auto identity = identity_.Get();
  if (!identity) {
    return;
  }
  const RegistrationPublishOpts publish = card_ ? card_() : RegistrationPublishOpts{};
  std::vector<Relay> relays;
  {
    std::lock_guard lock(mutex_);
    for (const State& state : states_) {
      if (std::find(due.begin(), due.end(), state.relay.origin) != due.end()) {
        relays.push_back(state.relay);
      }
    }
  }
  for (const Relay& relay : relays) {
    Register(relay, identity->nickname, publish, now_ms);
  }
}

void RelayRegistrationsWorkflow::Register(const Relay& relay, const std::string& nickname,
                                          const RegistrationPublishOpts& publish, const int64_t now_ms) {
  // The network half only: the identity keeps the preferred relay's registration, not this one's.
  auto result = RenewNetworkOnly(*relay.client, identity_, nickname, {}, publish);
  const bool ok = result && result->success;
  {
    std::lock_guard lock(mutex_);
    const auto state = std::find_if(states_.begin(), states_.end(),
                                    [&relay](const State& s) { return s.relay.origin == relay.origin; });
    if (state == states_.end() || state->leaving) {
      if (state != states_.end() && ok && !result->registration_id.empty()) {
        state->registration_id = result->registration_id; // the one the revoke after this run removes
      }
      log().info << "registration on " << logging::LogAddress(NormalizeRegistrationBackend(relay.origin))
                 << " answered after it left our relays; dropped";
      return; // no longer ours: revoked there after this answer (Revoke waits for this run)
    }
    if (ok) {
      state->unmoved_retry_ms =
          state->registered && EndDidNotMove(state->expires_at, result->expires_at) ? MonoNow() + kUnmovedRetryMs : 0;
      state->registered = true;
      state->expires_at = result->expires_at;
      state->card_issued_at = CardIssuedAt(publish);
      if (!result->registration_id.empty()) {
        state->registration_id = result->registration_id;
      }
      state->backoff_ms = 0;
      state->next_try_ms = 0;
    } else if (!result && IsPermanentRelayRefusal(result.error())) {
      state->next_try_ms = MonoNow() + kRefusedRetryMs; // until one side is updated: once a day
    } else {
      state->backoff_ms = state->backoff_ms == 0 ? kFirstRetryMs : std::min(state->backoff_ms * 2, kMaxRetryMs);
      state->next_try_ms = MonoNow() + state->backoff_ms;
    }
  }
  const std::string reason = ok ? std::string() : (result ? result->message : result.error().message);
  // The page words the code; the log keeps what the relay or the network said.
  const std::string code =
      ok ? std::string() : (result ? kRegistrationRefused : RelayRegistrationFailureCode(result.error()));
  if (on_result_) {
    on_result_(
        relay.origin,
        ok ? RelayRegistrationRecord{.state = RelayRegistrationRecord::State::Registered,
                                     .expires_at = result->expires_at,
                                     .card_issued_at = CardIssuedAt(publish),
                                     .registration_id = result->registration_id,
                                     .at_ms = now_ms}
           : RelayRegistrationRecord{.state = RelayRegistrationRecord::State::Failed, .reason = code, .at_ms = now_ms});
  }
  if (!ok) {
    log().warning << "registration on " << logging::LogAddress(NormalizeRegistrationBackend(relay.origin))
                  << " failed: " << logging::LogOutsideText(reason); // a refusal is the relay's own words
    return;
  }
  log().info << "registered on " << logging::LogAddress(NormalizeRegistrationBackend(relay.origin));
  KeepOnIdentity(*result);
  if (on_receipt_ && result->receipt) {
    on_receipt_(relay.origin, *result->receipt);
  }
  if (on_registered_) {
    on_registered_(relay.origin);
  }
}

void RelayRegistrationsWorkflow::KeepOnIdentity(const RegistrationResult& result) {
  if (auto kept = identity_.Modify([&result](LocalIdentity& identity) {
        // A relay took the account's registration: the profile holds it from now on, preferred relay or not.
        bool changed = !identity.account_held;
        identity.account_held = true;
        // Only the org's relay answers with a key (HttpRegistrationClient::SetTakesBackendLlmKey): the key is the
        // org's, wherever our preferred relay is.
        if (!result.llm_token.empty() && (identity.backend_llm_api_key != result.llm_token ||
                                          identity.backend_llm_token_expires_at != result.llm_token_expires_at)) {
          identity.backend_llm_api_key = result.llm_token;
          identity.backend_llm_token_expires_at = result.llm_token_expires_at;
          identity.backend_llm_guest_api_key.clear();
          changed = true;
        }
        return changed; // nothing new: nothing written
      });
      !kept) {
    log().warning << "Registration not kept on the identity: " << kept.error().message;
  }
}

bool RelayRegistrationsWorkflow::Lost(const std::string& origin, const int64_t now_ms) {
  std::lock_guard lock(mutex_);
  const auto state = std::find_if(states_.begin(), states_.end(),
                                  [&origin](const State& s) { return SameRelay(s.relay.origin, origin); });
  if (state == states_.end() || state->leaving || !state->registered) {
    return false;
  }
  state->registered = false;
  (void)now_ms; // the wall clock: the loss is timed on the retries' own clock
  state->next_try_ms = state->loss.Lost(MonoNow());
  log().warning << "registration on " << logging::LogAddress(NormalizeRegistrationBackend(state->relay.origin))
                << " lost; registering again" << (state->loss.backoff_ms > 0 ? " after a backoff" : "");
  return true;
}

void RelayRegistrationsWorkflow::MakeDue(const std::string& origin) {
  std::lock_guard lock(mutex_);
  for (State& state : states_) {
    if (SameRelay(state.relay.origin, origin) && !state.leaving) {
      state.registered = false;
      state.next_try_ms = 0;
      state.backoff_ms = 0;
      state.unmoved_retry_ms = 0;
    }
  }
}

bool RelayRegistrationsWorkflow::Registered(const std::string& origin) const {
  std::lock_guard lock(mutex_);
  return std::any_of(states_.begin(), states_.end(),
                     [&origin](const State& s) { return s.registered && !s.leaving && s.relay.origin == origin; });
}

std::string RelayRegistrationsWorkflow::RegistrationId(const std::string& origin) const {
  std::lock_guard lock(mutex_);
  const auto state =
      std::find_if(states_.begin(), states_.end(), [&origin](const State& s) { return s.relay.origin == origin; });
  return state == states_.end() ? std::string() : state->registration_id;
}

std::vector<std::string> RelayRegistrationsWorkflow::RegisteredOrigins() const {
  std::lock_guard lock(mutex_);
  std::vector<std::string> out;
  for (const State& state : states_) {
    if (state.registered && !state.leaving) {
      out.push_back(state.relay.origin);
    }
  }
  return out;
}

Roe<void> RelayRegistrationsWorkflow::Revoke(const std::string& origin) {
  std::shared_ptr<IRegistrationClient> client;
  std::string registration_id;
  {
    std::lock_guard lock(mutex_);
    const auto state =
        std::find_if(states_.begin(), states_.end(), [&origin](const State& s) { return s.relay.origin == origin; });
    if (state == states_.end()) {
      return Error("not one of our other relays");
    }
    client = state->relay.client;
    state->registered = false;
    state->leaving = true; // from now on: an answer in flight there is dropped
  }
  // After a run in progress: its registration there, if any, is the one this removes (read its id after it).
  const std::lock_guard after_run(run_mutex_);
  if (closed_.load(std::memory_order_acquire)) {
    return Error("closed");
  }
  {
    std::lock_guard lock(mutex_);
    const auto state =
        std::find_if(states_.begin(), states_.end(), [&origin](const State& s) { return s.relay.origin == origin; });
    if (state != states_.end()) {
      registration_id = state->registration_id;
    }
  }
  return RevokeRegistrationWithIdentity(*client, identity_, registration_id);
}

void RelayRegistrationsWorkflow::Rejoin(const std::string& origin) {
  std::lock_guard lock(mutex_);
  for (State& state : states_) {
    if (SameRelay(state.relay.origin, origin) && state.leaving) {
      state.leaving = false;
      state.registered = false;
      state.next_try_ms = 0;
      state.backoff_ms = 0;
      state.unmoved_retry_ms = 0;
    }
  }
}

void RelayRegistrationsWorkflow::RevokeAll() {
  {
    std::lock_guard lock(mutex_);
    for (State& state : states_) {
      state.registered = false;
      state.leaving = true;
    }
  }
  const std::lock_guard after_run(run_mutex_);
  if (closed_.load(std::memory_order_acquire)) {
    return;
  }
  std::vector<std::pair<Relay, std::string>> relays; // with the registration id each answered (after any run)
  {
    std::lock_guard lock(mutex_);
    for (const State& state : states_) {
      relays.emplace_back(state.relay, state.registration_id);
    }
  }
  for (const auto& [relay, registration_id] : relays) {
    if (auto revoked = RevokeRegistrationWithIdentity(*relay.client, identity_, registration_id); !revoked) {
      log().warning << "revoke on " << logging::LogAddress(NormalizeRegistrationBackend(relay.origin))
                    << " failed: " << logging::LogOutsideText(revoked.error().message); // may be the relay's words
    }
  }
}

void RelayRegistrationsWorkflow::Close() {
  closed_.store(true, std::memory_order_release);
  const std::lock_guard after_run(run_mutex_); // a run or a revoke in progress ends first
}

} // namespace pp::core
