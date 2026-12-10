#include "core/net/BackendLlmKeyRenewal.h"

#include "core/base/Secret.h"
#include "core/types/CommonNames.h"

namespace pp::core {

namespace {

std::string Resolved(const LocalIdentity& identity) {
  return ResolveBackendLlmApiKey(identity.backend_llm_api_key.Reveal(), identity.backend_llm_guest_api_key.Reveal());
}

} // namespace

std::string StoredBackendLlmKey(const BackendLlmKeyStore& store) {
  const std::optional<LocalIdentity> identity = store.get ? store.get() : std::nullopt;
  return identity ? Resolved(*identity) : std::string();
}

Roe<std::string> StoreBackendGuestKeyIfNone(const BackendLlmKeyStore& store, const SecretText& key,
                                            const std::string& expected_account_id) {
  if (!store.modify) {
    return Error("Backend LLM key store is not wired");
  }
  if (expected_account_id.empty()) {
    return Error("Backend LLM key not stored: no account to store it for");
  }
  bool other_account = false;
  std::string stored;
  auto changed = store.modify([&](LocalIdentity& identity) {
    if (identity.account_id != expected_account_id) {
      other_account = true;
      return false;
    }
    if (std::string current = Resolved(identity); !current.empty()) {
      stored = std::move(current); // a key came meanwhile (a renewal, a 401 heal): it stays
      return false;
    }
    identity.backend_llm_guest_api_key = key;
    stored = key.Reveal();
    return true;
  });
  if (!changed) {
    return changed.error();
  }
  if (other_account) {
    return Error("Backend LLM key not stored: the identity is another account now");
  }
  return stored;
}

Roe<BackendLlmKeyRenewal> RenewBackendLlmKey(const BackendLlmKeyStore& store, const std::string& rejected,
                                             const std::string& llm_base_url) {
  if (!store.get || !store.modify || !store.mint) {
    return Error("Backend LLM key store is not wired");
  }
  const std::optional<LocalIdentity> before = store.get();
  if (!before || before->account_id.empty()) {
    return Error("Messaging is not ready"); // no account to mint for (nor to check the write against)
  }
  if (std::string current = Resolved(*before); !current.empty() && !(SecretText(current) == SecretText(rejected))) {
    return BackendLlmKeyRenewal{.key = std::move(current), .reused = true}; // another turn already replaced it
  }
  // The registered token was refused (expired, an older epoch, the legacy key retired): renewed at the org's relay
  // first, so a registered user keeps the registered limits; a guest key only when that fails.
  if (store.renew_token && !before->backend_llm_api_key.empty() &&
      before->backend_llm_api_key == SecretText(rejected)) {
    auto renewed = store.renew_token();
    if (renewed && !renewed->empty() && !(SecretText(*renewed) == SecretText(rejected))) {
      return BackendLlmKeyRenewal{.key = std::move(*renewed), .reused = false};
    }
    // Refused, or another renewal ran meanwhile (one per 10 s per account): a token stored since is the one to use.
    if (const std::optional<LocalIdentity> now = store.get(); now && now->account_id == before->account_id &&
                                                              !now->backend_llm_api_key.empty() &&
                                                              !(now->backend_llm_api_key == SecretText(rejected))) {
      return BackendLlmKeyRenewal{.key = now->backend_llm_api_key.Reveal(), .reused = true};
    }
  }
  // The registered key was refused and a guest key is stored beside it: ask with that one first; mint only when there
  // is no other key to try.
  if (!before->backend_llm_guest_api_key.empty() && !(before->backend_llm_guest_api_key == SecretText(rejected))) {
    return BackendLlmKeyRenewal{.key = before->backend_llm_guest_api_key.Reveal(), .reused = true};
  }
  auto minted = store.mint(llm_base_url);
  if (!minted) {
    return minted.error();
  }
  // One modify, on the identity as stored now (the mint took a while): only the guest key field is written.
  bool other_account = false;
  std::optional<std::string> kept;
  auto changed = store.modify([&](LocalIdentity& identity) {
    if (identity.account_id != before->account_id) {
      other_account = true;
      return false;
    }
    // A key stored during the mint (another turn, the unlock's mint) stays and is reused: not overwritten.
    const SecretText refused(rejected);
    const auto fresh = [&](const SecretText& now, const SecretText& was) {
      return !now.empty() && !(now == was) && !(now == refused);
    };
    if (fresh(identity.backend_llm_api_key, before->backend_llm_api_key)) {
      kept = identity.backend_llm_api_key.Reveal();
      return false;
    }
    if (fresh(identity.backend_llm_guest_api_key, before->backend_llm_guest_api_key)) {
      kept = identity.backend_llm_guest_api_key.Reveal();
      return false;
    }
    identity.backend_llm_guest_api_key = minted->llm_api_key; // replaces a refused guest key; a registered one stays
    return true;
  });
  if (!changed) {
    return changed.error();
  }
  if (other_account) {
    return Error("Backend LLM key not stored: the identity is another account now");
  }
  if (kept) {
    return BackendLlmKeyRenewal{.key = std::move(*kept), .reused = true};
  }
  return BackendLlmKeyRenewal{.key = minted->llm_api_key.Reveal(), .reused = false};
}

Roe<void> CommitBackendLlmKey(const BackendLlmKeyStore& store, const std::string& rejected) {
  if (!store.modify) {
    return Error("Backend LLM key store is not wired");
  }
  if (rejected.empty()) {
    return {};
  }
  return store.modify([&](LocalIdentity& identity) {
    if (identity.backend_llm_api_key.empty() || !(identity.backend_llm_api_key == SecretText(rejected))) {
      return false;
    }
    identity.backend_llm_api_key.clear();
    identity.backend_llm_token_expires_at.clear();
    return true;
  });
}

} // namespace pp::core
