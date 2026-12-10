#pragma once

#include "core/net/BackendGuestLlmClient.h"
#include "core/people/types/IdentityTypes.h"
#include "common/Error.h"

#include <functional>
#include <optional>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * What renewing the backend LLM key after an HTTP 401 reads and writes: the stored identity, its save, and the
 * guest mint. The app passes the identity store and MintBackendGuestLlmKey; tests pass fakes.
 */
struct BackendLlmKeyStore {
  std::function<std::optional<LocalIdentity>()> get;
  /**
   * One read-modify-write under the identity store's lock (IdentityStore::Modify): `change` edits the identity as
   * stored now and returns whether to save it. Never a whole identity read earlier: a writer on another thread (the
   * registration renewal) keeps its fields. `change` must not call back into the store.
   */
  std::function<Roe<void>(const std::function<bool(LocalIdentity& identity)>& change)> modify;
  std::function<Roe<BackendGuestLlmMintResult>(const std::string& llm_base_url)> mint;
  /**
   * Optional: renews the registered slot's token at the org's relay (`token/renew`) and stores it
   * (RenewBackendLlmTokenWithIdentity); returns the new token. Unset: a refused registered token is not renewed.
   */
  std::function<Roe<std::string>()> renew_token;
};

struct BackendLlmKeyRenewal {
  std::string key;     // the Bearer to ask again with
  bool reused = false; // the stored key had already changed: nothing was minted
};

/** The Bearer stored now: registered, else guest ("" when none, or the identity is unreadable). */
std::string StoredBackendLlmKey(const BackendLlmKeyStore& store);

/**
 * Stores `key` as the guest key unless a key is stored already (registered or guest: kept, and returned), in one
 * modify. `expected_account_id`: the account `key` was minted for; another account stored now (the profile changed
 * meanwhile), or an empty `expected_account_id`, is refused and nothing is written. Returns the Bearer stored after it.
 */
Roe<std::string> StoreBackendGuestKeyIfNone(const BackendLlmKeyStore& store, const SecretText& key,
                                            const std::string& expected_account_id);

/**
 * The gateway refused `rejected`. When the stored key is another one, that one (reused); when the refused one is the
 * registered token, first that token renewed (`renew_token`: a registered user stays registered; a renewal another
 * caller made meanwhile is reused); then a different guest key stored beside it (reused, nothing minted). Else mint a guest key at
 * `llm_base_url` and store it beside the registered key, which is kept until a retry with the guest key is answered
 * (CommitBackendLlmKey). One modify after the mint: the stored key is never empty meanwhile; a key other than
 * `rejected` stored during the mint is kept (reused), and an identity of another account then is refused.
 */
Roe<BackendLlmKeyRenewal> RenewBackendLlmKey(const BackendLlmKeyStore& store, const std::string& rejected,
                                             const std::string& llm_base_url);

/**
 * A retry with the renewed key was answered: drop the registered key if it is still `rejected` (one
 * read-modify-write; nothing is written when there is nothing to drop). Never re-registers.
 */
Roe<void> CommitBackendLlmKey(const BackendLlmKeyStore& store, const std::string& rejected);

} // namespace pp::core
