#pragma once

#include "core/base/Secret.h"
#include "core/net/RelayAudience.h"

#include "mesh/types/DirectoryTypes.h"
#include "common/Error.h"
#include "common/ValueJson.h"
#include "mesh/types/IDirectoryClient.h"

#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>
#include "core/types/CommonNames.h"

namespace pp::core {

/** Optional register/finish extras (a mesh_node's publish). */
struct RegistrationPublishOpts {
  /** Empty → omit (server defaults person). Values: person | mesh_node. */
  std::string entity_kind;
  bool has_capabilities = false;
  mesh::MeshCapabilitiesAd capabilities;
  /** What a mesh_node runs: sent when set; the directory lists them as the node's own claims. */
  int amp_wire = 0;
  std::string node_version;
  std::vector<std::string> features;
  /**
   * The account's signed account card, on register/finish only: the relay stores the newest and reads the account's
   * relays and initiation floor from it. Unset: none sent (a serving node).
   */
  std::optional<pp::common::Object> account_card;
  /**
   * The relays holding this node's reservations (mesh RelayNames.h), on register/start and register/finish. Set: the
   * body carries `relays` (through NamedRelays with the registering peer_id; `[]` when none) and `multiaddrs` even
   * when empty, so the directory drops what the node no longer has (an omitted key keeps the stored value, `[]`
   * clears it). A publishing node sets it every time. Unset: neither is added (a person's registration).
   */
  std::optional<std::vector<std::string>> relays;
};

/**
 * register/start's and register/finish's shared extras into `body`: entity_kind and capabilities, what a mesh_node
 * runs. Not the account card (finish only).
 */
void ApplyRegistrationPublishOpts(pp::common::Object& body, const RegistrationPublishOpts& publish);

/** A `GET /v1/mesh/nodes` body's rows, with what each node says it runs when it says it. */
Roe<std::vector<mesh::MeshNodeHit>> MeshNodeHitsFromDirectoryJson(const std::string& json);

struct RegistrationResult {
  bool success = false;
  std::string account_id;
  std::string message;
  /**
   * The backend LLM token register/finish answers (`llm_token`; only the org's relay's is kept), and when it
   * expires (`llm_token_expires_at`, ISO-8601, 7 days): renewed before then with `token/renew` (RenewLlmToken).
   */
  SecretText llm_token;
  std::string llm_token_expires_at;
  /** ISO-8601 registration expiry from register/finish. */
  std::string expires_at;
  /**
   * The registration's id at that relay (`registration_id`): new for a fresh registration, the same
   * across its renewals; a revoke names it. Empty when the relay gave none.
   */
  std::string registration_id;
  /**
   * What the relay did with the account card sent (`stored`, `same`, `stale`); empty when none was sent. `stale`: the
   * relay holds a newer card (another device of the account wrote it); the registration still holds. Read through
   * AccountCardStale.
   */
  std::string account_card_status;
  /** Set by the registration flow, not the wire: the `issued_at` of the card the relay answered for (0: none). */
  int64_t account_card_issued_at = 0;
  /** The directory entry now carries the account's KEM key binding (the relay stored it). */
  bool kem_bound = false;
  /**
   * The provider receipt register/finish answered (`receipt`, pp-specs PROVIDER_RECEIPT.md § Calls), as JSON:
   * ProviderReceipts keeps it. None: the provider issues no receipts yet (option C).
   */
  std::optional<Object> receipt;
  /** Set by the registration flow, not the wire: the normalized base URL of the registry that finished it. */
  std::string registered_backend_url;
};

/** `account_card_status` `stale`: the relay keeps a newer card than the one sent. */
inline bool AccountCardStale(const RegistrationResult& result) {
  return result.account_card_status == "stale";
}

/** What `POST /api/llm/v1/token/renew` answers: a fresh backend LLM token and when it expires (ISO-8601). */
struct LlmTokenRenewal {
  SecretText llm_token;
  std::string llm_token_expires_at;
};

/** What `POST /v1/register/start` answers (no `signature_alg`: the typed key names its algorithm). */
struct RegistrationStartResult {
  std::string challenge;
  std::string expires_at;
};

/** The relay's registry: register (start, finish), the nickname, revoke. The signed ones name the relay. */
class IRegistrationClient {
public:
  virtual ~IRegistrationClient() = default;
  /** The registry this client talks to; empty when unknown (the registration is then not bound to a backend). */
  virtual std::string BaseUrl() const { return {}; }
  /** Who this relay's commands are signed for (its pin); none: nothing can be signed for it. */
  virtual IRelayAudience* Audience() const = 0;
  virtual Roe<RegistrationStartResult> StartRegistration(const std::string& public_key_b64, const std::string& nickname,
                                                         const std::string& kem_public_key_b64 = "",
                                                         const std::string& peer_id = "",
                                                         const std::vector<std::string>& multiaddrs = {},
                                                         const RegistrationPublishOpts& publish = {}) = 0;
  /**
   * `signed_finish`: the audience, timestamp, area and typed signature over BuildRegistrationSignBytes. The keys are
   * typed (`public_key`, `kem_public_key_b64`); `kem_binding_b64` is the account's KEM binding v2 blob.
   */
  virtual Roe<RegistrationResult> FinishRegistration(
      const std::string& challenge, const std::string& public_key_b64, const std::string& nickname,
      const SignedRelayCommand& signed_finish, const std::string& kem_public_key_b64 = "",
      const std::string& kem_binding_b64 = "", const std::string& peer_id = "",
      const std::vector<std::string>& multiaddrs = {}, const RegistrationPublishOpts& publish = {}) = 0;
  virtual Roe<RegistrationResult> UpdateNickname(const std::string& new_nickname,
                                                 const SignedRelayCommand& signed_update,
                                                 const std::string& account_id) = 0;
  /**
   * Removes this account's registration `registration_id` (BuildAccountRevokeSignBytes). Another id held there now:
   * Err::Auth::ScopeMismatch (`409 registration_mismatch`), nothing removed.
   */
  virtual Roe<void> RevokeRegistration(const std::string& account_id, const std::string& registration_id,
                                       const SignedRelayCommand& signed_revoke) = 0;
  /**
   * Whether this relay's backend LLM token is the account's (the org's relay): its register/finish token is
   * kept, and RenewLlmToken renews it.
   */
  virtual bool TakesBackendLlmKey() const { return false; }
  /**
   * A fresh backend LLM token from this relay's `POST /api/llm/v1/token/renew` (signed: BuildLlmTokenRenewSignBytes); it
   * does not invalidate the token held now. Not every client can (default: an error).
   */
  virtual Roe<LlmTokenRenewal> RenewLlmToken(const std::string& account_id, const SignedRelayCommand& signed_renew) {
    (void)account_id;
    (void)signed_renew;
    return Error("This registry does not renew backend LLM tokens");
  }
};

} // namespace pp::core
