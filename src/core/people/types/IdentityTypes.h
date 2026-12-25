#pragma once

#include "core/base/Secret.h"

#include <cstdint>
#include <string>

namespace pp::core {

/** LocalIdentity::card_intent values. */
inline constexpr const char kCardIntentFresh[] = "fresh";
inline constexpr const char kCardIntentJoin[] = "join";

/** Private keys, the recovery seed and API keys are SecretText (common/Secret.h): they cannot be logged. */
struct LocalIdentity {
  /**
   * Device ML-DSA-65 public key (base64). Derives Peer ID / libp2p Noise identity.
   * Not the person/account signing key (account_signing_*).
   */
  std::string public_key_b64;
  /** Device ML-DSA-65 private key (base64). Plaintext only in memory; on disk inside identity.enc. */
  SecretText private_key_b64;
  /** Account ML-DSA-65 public key (base64). Empty until minted. */
  std::string account_signing_public_key_b64;
  /** Account ML-DSA-65 private key (base64). Under DEK with the rest of identity.enc. */
  SecretText account_signing_private_key_b64;
  /**
   * Portable person id: account:<base64url-unpadded(BLAKE2b-256(ML-DSA-65 pk))>.
   * Empty until account key material exists.
   */
  std::string account_id;
  /** Account ML-KEM-768 public key (base64). Directory encapsulate-to for public/group auto-key. */
  std::string kem_public_key_b64;
  /** Account ML-KEM-768 private key (base64). Copied on link-device; not the device key. */
  SecretText kem_private_key_b64;
  /**
   * This device's own ML-KEM-768 key pair (base64): peers open sessions with this device under it.
   * Never leaves the device (not in a link bundle, nor in the account locker); minted on first load.
   */
  std::string device_kem_public_key_b64;
  SecretText device_kem_private_key_b64;
  /**
   * The 32-byte recovery seed the account keys derive from (base64) — the recovery phrase's content. Empty for an
   * account minted before recovery seeds (random account keys: no phrase) or a node (its own seed). Under DEK with the
   * rest of identity.enc; travels with the account keys in a link bundle.
   */
  SecretText recovery_seed_b64;
  /**
   * How this device enters its account's device list on its next card: `fresh` — a list holding only itself, as the
   * account's master (after a restore from the recovery phrase); `join` — appended to the newest list (after a link;
   * the master's transfer code is its consent). Empty once done, and for a device already on the list.
   */
  std::string card_intent;
  std::string nickname;
  /** Device endpoint: mesh PeerId base58; derived in memory from device ML-DSA pubkey. */
  std::string peer_id;
  /**
   * The registered slot: the backend LLM token the org's relay issued this account (`llm_token` from register/finish
   * or `token/renew`; plaintext in memory, persisted inside identity.enc). Empty until registered. A Bearer in this
   * slot is a registered user's, whatever it looks like.
   */
  SecretText backend_llm_api_key;
  /**
   * When the registered slot's token expires (`llm_token_expires_at`, ISO-8601); it is renewed before then
   * (BackendLlmTokenRenewDue). Empty: not known (a key kept before the app read it), renewed at once.
   */
  std::string backend_llm_token_expires_at;
  /**
   * The guest slot: a free-tier guest backend LLM Bearer minted without registration (`guest/start`).
   * Ignored when backend_llm_api_key is set. Cleared after successful register/finish.
   */
  SecretText backend_llm_guest_api_key;
  /** Registered on the relay: its inbox is addressed by `account_id`. */
  bool registered = false;
  /**
   * This profile holds its account: it was imported onto it (a link or a restore) or registered at a relay from it;
   * until then the account an identity mints is a placeholder. Kept in identity.enc, not with one relay's
   * registration: no registration answer, relay change or leave clears it, and IdentityStore keeps it on every save;
   * only a new mint starts it false. An identity saved before it reads as held when a registration field is set, in
   * identity.enc or in the open relay's registration.enc; one registered only at another relay reads as held once it
   * opens there (or registers again). An import never replaces a held account (LinkDeviceCoordinator::ImportAccount).
   */
  bool account_held = false;
  /** ISO-8601 expiry from register/finish; empty until registered or if server omitted it. */
  std::string registration_expires_at;
  /**
   * The normalized registration base URL the identity registered at (RegisteredAtBackend). Empty for a registration
   * recorded before this field existed; either way the registration is renewed once against the current backend.
   */
  std::string registered_backend_url;
  /**
   * The registration's id at the preferred relay (`registration_id` from register/finish): a revoke names it, so a late
   * one leaves a newer registration alone. Empty: none answered yet.
   */
  std::string registration_id;
  /**
   * Own initiation floor (pp_credit minor units). Default 0.
   * Set from the app's config; published in the account card, which is the account's word: a sibling's newer card sets
   * it here, as its nickname does.
   */
  int64_t initiation_floor = 0;
  /**
   * The `issued_at` of the account card the relay last answered for at register/finish (0: none sent): a newer card
   * of ours registers again (ShouldPublishAccountCard).
   */
  int64_t registered_card_issued_at = 0;
  /**
   * The preferred relay's last renewal left the end where it was (its paid time caps it): the end is not a reason to
   * renew again before this (Unix ms; 0: none), only a newer card, another relay or the end passing (pp-specs
   * NODE_RELAY_RECORDS.md § Membership: no sooner than six hours). An app that does not know the key reads none.
   */
  int64_t registration_unmoved_retry_at = 0;
  /**
   * The relay's directory entry carries this account's KEM key binding (core/crypto/KemKeyBinding.h):
   * peers take the KEM key only with it. A registration from before bindings re-registers once.
   */
  bool kem_binding_published = false;
};

} // namespace pp::core
