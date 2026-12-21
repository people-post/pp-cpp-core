#include "core/net/internal/RelayRegistrationClient.h"

#include "core/error/AppError.h"
#include "core/net/RelayPayment.h"

#include "mesh/types/RelayNames.h"

#include <utility>
#include "common/ValueJson.h"

namespace pp::core {

namespace {

Value StringArray(const std::vector<std::string>& items) {
  std::vector<Value> out;
  out.reserve(items.size());
  for (const std::string& item : items) {
    out.push_back(Value(item));
  }
  return ArrayValue(std::move(out));
}

/**
 * The node's addresses, and with `publish.relays` set its relays: both lists always, `[]` included, so the directory
 * clears what the node no longer has. Without it, the addresses only when there are some (a person's registration).
 */
void PutReach(Object& body, const std::string& peer_id, const std::vector<std::string>& multiaddrs,
              const RegistrationPublishOpts& publish) {
  if (!multiaddrs.empty() || publish.relays) {
    body.set("multiaddrs", StringArray(multiaddrs));
  }
  if (publish.relays) {
    body.set("relays", StringArray(mesh::NamedRelays(*publish.relays, peer_id)));
  }
}

bool Ok(const RelayAnswer& answer) {
  return answer.status >= 200 && answer.status < 300;
}

} // namespace

Error RegistrationHttpStatusError(const std::string& step, const long status_code) {
  const bool refused = status_code >= 400 && status_code < 500 && status_code != 408 && status_code != 429;
  return AppError::Network(refused ? Err::Network::HttpRejected : Err::Network::HttpError,
                           "Registration " + step + " failed with status " + std::to_string(status_code));
}

Error RegistryRefusal(IRelayAudience* audience, const std::string& action, const long status_code,
                      const std::string& body) {
  if (auto typed = NoteRelayRefusal(audience, status_code, body)) {
    return *typed;
  }
  if (auto payment = RelayAccountPaymentRefusal(status_code, body)) {
    return *payment;
  }
  const std::string code = RelayRefusalCode(body);
  if (status_code == 409 && (code == "registration_mismatch" || code == "binding_mismatch")) {
    return AppError::Auth(Err::Auth::ScopeMismatch, action + ": " + code);
  }
  return Error(action + " failed with status " + std::to_string(status_code));
}

RelayRegistrationClient::RelayRegistrationClient(std::shared_ptr<IRelayTransport> transport)
    : transport_(std::move(transport)) {}

Roe<RegistrationStartResult> RelayRegistrationClient::StartRegistration(
    const std::string& public_key_b64, const std::string& nickname, const std::string& kem_public_key_b64,
    const std::string& peer_id, const std::vector<std::string>& multiaddrs, const RegistrationPublishOpts& publish) {
  if (kem_public_key_b64.empty()) {
    return Error("kem_public_key_b64 is required");
  }
  Object body;
  body.set("public_key", public_key_b64);
  body.set("nickname", nickname);
  body.set("kem_public_key_b64", kem_public_key_b64);
  if (!peer_id.empty()) {
    body.set("peer_id", peer_id);
  }
  PutReach(body, peer_id, multiaddrs, publish);
  ApplyRegistrationPublishOpts(body, publish);
  const auto answer = transport_->Call(relay_op::kRegisterStart, body);
  if (!answer) {
    return answer.error();
  }
  if (!Ok(*answer)) {
    if (auto payment = RelayAccountPaymentRefusal(answer->status, answer->body)) {
      return *payment; // a priced relay, and no paid time there yet
    }
    if (auto invite = RelayInviteRefusal(answer->status, answer->body)) {
      return *invite; // a node relay that holds no registration of ours, and no usable invite went
    }
    return RegistrationHttpStatusError("start", answer->status);
  }
  auto root = TryParseObject(answer->body);
  auto challenge = root ? root->getString("challenge") : std::nullopt;
  if (!challenge) {
    return Error("Invalid registration start JSON");
  }
  RegistrationStartResult result;
  result.challenge = *challenge;
  if (auto expires = root->getString("expires_at")) {
    result.expires_at = *expires;
  }
  return result;
}

Roe<RegistrationResult> RelayRegistrationClient::FinishRegistration(
    const std::string& challenge, const std::string& public_key_b64, const std::string& nickname,
    const SignedRelayCommand& signed_finish, const std::string& kem_public_key_b64, const std::string& kem_binding_b64,
    const std::string& peer_id, const std::vector<std::string>& multiaddrs, const RegistrationPublishOpts& publish) {
  if (kem_public_key_b64.empty()) {
    return Error("kem_public_key_b64 is required");
  }
  Object body;
  body.set("challenge", challenge);
  body.set("public_key", public_key_b64);
  body.set("nickname", nickname);
  PutSignedRelayCommand(body, signed_finish);
  body.set("kem_public_key_b64", kem_public_key_b64);
  if (!kem_binding_b64.empty()) {
    body.set("kem_binding_b64", kem_binding_b64); // KEM binding v2
  }
  if (!peer_id.empty()) {
    body.set("peer_id", peer_id);
  }
  PutReach(body, peer_id, multiaddrs, publish);
  ApplyRegistrationPublishOpts(body, publish);
  if (publish.account_card) {
    body.set("account_card", *publish.account_card);
  }
  const auto answer = transport_->Call(relay_op::kRegister, body);
  if (!answer) {
    return answer.error();
  }
  if (!Ok(*answer)) {
    // A refusal the relay names (wrong_audience: the pin is checked again) first; else refused or not by status.
    if (auto typed = NoteRelayRefusal(audience_.get(), answer->status, answer->body)) {
      return *typed;
    }
    if (auto payment = RelayAccountPaymentRefusal(answer->status, answer->body)) {
      return *payment; // a priced relay, and no paid time there yet
    }
    if (auto invite = RelayInviteRefusal(answer->status, answer->body)) {
      return *invite;
    }
    return RegistrationHttpStatusError("finish", answer->status);
  }
  auto root = TryParseObject(answer->body);
  RegistrationResult result{.success = true};
  if (root) {
    if (auto success = root->getIf<bool>("success")) {
      result.success = *success;
    }
    if (auto account_id = root->getString("account_id")) {
      result.account_id = *account_id;
    }
    if (auto message = root->getString("message")) {
      result.message = *message;
    }
    // The org's token only; the legacy `llm_api_key` beside it is not read (relay 1.0 removes it).
    if (auto llm_token = root->getString("llm_token"); llm_token && takes_llm_key_.load(std::memory_order_relaxed)) {
      result.llm_token = *llm_token;
      result.llm_token_expires_at = root->getString("llm_token_expires_at").value_or("");
    }
    if (auto expires_at = root->getString("expires_at")) {
      result.expires_at = *expires_at;
    }
    result.registration_id = root->getString("registration_id").value_or("");
    result.account_card_status = root->getString("account_card_status").value_or("");
    result.kem_bound = root->getIf<bool>("kem_bound").value_or(false);
    if (const Object* receipt = root->getObject("receipt")) {
      result.receipt = *receipt;
    }
  }
  return result;
}

Roe<RegistrationResult> RelayRegistrationClient::UpdateNickname(const std::string& new_nickname,
                                                                const SignedRelayCommand& signed_update,
                                                                const std::string& account_id) {
  Object body;
  body.set("account_id", account_id);
  body.set("nickname", new_nickname);
  PutSignedRelayCommand(body, signed_update);
  const auto answer = transport_->Call(relay_op::kProfile, body);
  if (!answer) {
    return answer.error();
  }
  if (!Ok(*answer)) {
    return RegistryRefusal(audience_.get(), "Nickname update", answer->status, answer->body);
  }
  return RegistrationResult{.success = true, .message = "Nickname updated"};
}

Roe<void> RelayRegistrationClient::RevokeRegistration(const std::string& account_id, const std::string& registration_id,
                                                      const SignedRelayCommand& signed_revoke) {
  Object body;
  body.set("account_id", account_id);
  body.set("registration_id", registration_id);
  PutSignedRelayCommand(body, signed_revoke);
  const auto answer = transport_->Call(relay_op::kRevoke, body);
  if (!answer) {
    return answer.error();
  }
  if (!Ok(*answer)) {
    return RegistryRefusal(audience_.get(), "Registration revoke", answer->status, answer->body);
  }
  return {};
}

} // namespace pp::core
