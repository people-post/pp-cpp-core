#pragma once

#include "core/net/OrgBackendClients.h"
#include "core/net/RelayAudience.h"
#include "core/net/RelayTransport.h"

#include <atomic>
#include <memory>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * The error for a register/start or register/finish answered `status_code` (not 2xx): a 4xx but 408 / 429 is the
 * server refusing the registration (Network HttpRejected: sending it again will not help), anything else HttpError.
 * `step` is "start" or "finish"; the message keeps its old words.
 */
Error RegistrationHttpStatusError(const std::string& step, long status_code);
/**
 * A refused registry or device call: the audience's codes (MR007) typed; `409 registration_mismatch` /
 * `binding_mismatch` Err::Auth::ScopeMismatch; the rest by status.
 */
Error RegistryRefusal(IRelayAudience* audience, const std::string& action, long status_code, const std::string& body);

/**
 * Registering with a relay over a transport (HTTPS, or Amp's `/pp/rpc/relay/1.0.0` for a node relay; RelayTransport.h):
 * `register_start`, the signed `register` (finish), `profile` (the nickname) and `revoke`, each its HTTPS request's body
 * — the same bytes on both bindings. HttpRegistrationClient is this on HTTPS.
 */
class RelayRegistrationClient : public IRegistrationClient {
public:
  explicit RelayRegistrationClient(std::shared_ptr<IRelayTransport> transport);
  /** Who register/finish, the profile and the revoke are signed for (the relay's pin, MR007). */
  void SetAudience(std::shared_ptr<IRelayAudience> audience) { audience_ = std::move(audience); }
  IRelayAudience* Audience() const override { return audience_.get(); }
  /**
   * Whether this relay's `llm_token` is kept (default yes). The Brief LLM token is the org's (multi-relay MR006):
   * a relay other than the org's answers with a token its own gateway takes, not the org's, so it is left out.
   */
  void SetTakesBriefLlmKey(bool takes) { takes_llm_key_.store(takes, std::memory_order_relaxed); }
  bool TakesBriefLlmKey() const override { return takes_llm_key_.load(std::memory_order_relaxed); }
  Roe<RegistrationStartResult> StartRegistration(const std::string& public_key_b64, const std::string& nickname,
                                                 const std::string& kem_public_key_b64 = "",
                                                 const std::string& peer_id = "",
                                                 const std::vector<std::string>& multiaddrs = {},
                                                 const RegistrationPublishOpts& publish = {}) override;
  Roe<RegistrationResult> FinishRegistration(const std::string& challenge, const std::string& public_key_b64,
                                             const std::string& nickname, const SignedRelayCommand& signed_finish,
                                             const std::string& kem_public_key_b64 = "",
                                             const std::string& kem_binding_b64 = "", const std::string& peer_id = "",
                                             const std::vector<std::string>& multiaddrs = {},
                                             const RegistrationPublishOpts& publish = {}) override;
  Roe<RegistrationResult> UpdateNickname(const std::string& new_nickname, const SignedRelayCommand& signed_update,
                                         const std::string& account_id) override;
  Roe<void> RevokeRegistration(const std::string& account_id, const std::string& registration_id,
                               const SignedRelayCommand& signed_revoke) override;

private:
  std::shared_ptr<IRelayTransport> transport_;
  std::shared_ptr<IRelayAudience> audience_;
  /** Set on the owner's thread, read by a registration on a worker. */
  std::atomic<bool> takes_llm_key_{true};
};

} // namespace pp::core
