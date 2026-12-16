#include "core/net/NodeClaimClient.h"

#include "core/net/RegistrationSignPayload.h"
#include "core/net/RelayIdentity.h"
#include "core/net/certificate/RelayCertificate.h"
#include "core/net/certificate/RelayOwnership.h"

#include "core/crypto/CryptoUtil.h"

#include <utility>
#include <variant>
#include "common/ValueJson.h"

namespace pp::core {

namespace {

constexpr char kAlreadyClaimedCode[] = "already_claimed";
constexpr char kInvalidClaimSecretCode[] = "invalid_claim_secret";
constexpr char kInvalidClaimCertificateCode[] = "invalid_claim_certificate";
constexpr char kBusyCode[] = "busy";

bool IsOk(const RelayAnswer& answer) {
  return answer.status >= 200 && answer.status < 300;
}

Error Refused(const std::string& call, const RelayAnswer& answer) {
  return Error("node claim: " + call + " refused (" + std::to_string(answer.status) + " " +
               RelayRefusalCode(answer.body) + ")");
}

} // namespace

NodeClaimClient::NodeClaimClient(std::shared_ptr<IRelayTransport> transport, std::string peer_id)
    : transport_(std::move(transport)),
      peer_id_(std::move(peer_id)),
      audience_(std::make_shared<FixedRelayAudience>(peer_id_)) {}

Roe<NodeClaimRequest> NodeClaimClient::RequestCard(const int64_t now_ms) {
  const auto answer = transport_->Call(relay_op::kClaimRequest, Object{});
  if (!answer) {
    return answer.error();
  }
  if (!IsOk(*answer)) {
    return Refused("claim_request", *answer);
  }
  const auto root = TryParseObject(answer->body);
  const auto card_bytes = Base64Decode(root ? root->getString("card_b64").value_or("") : std::string());
  if (!card_bytes || card_bytes->empty()) {
    return Error("node claim: the node answered no request card");
  }
  auto read =
      ReadCardFile(std::string_view(reinterpret_cast<const char*>(card_bytes->data()), card_bytes->size()), now_ms);
  if (!read) {
    return Error("node claim: the request card does not read: " + read.error().message);
  }
  if (read->card.entries.size() != 1 || !std::holds_alternative<CardRelayHost>(read->card.entries.front())) {
    return Error("node claim: the request card is not one relay-host entry");
  }
  const CardRelayHost& host = std::get<CardRelayHost>(read->card.entries.front());
  if (!host.SignedByHolder()) {
    return Error("node claim: the request card's entry is not signed");
  }
  if (host.peer_id != peer_id_) {
    return Error("node claim: the request card names another PeerId");
  }
  return NodeClaimRequest{.name = read->card.name, .host = host};
}

Roe<NodeClaimResult> NodeClaimClient::Claim(const NodeClaim& claim, const RelayAuthSigner& sign,
                                            const int64_t timestamp, const pp::ExtArea& ext) {
  auto signed_call = SignRelayCommand(
      audience_.get(), sign, timestamp,
      [&](const std::string& audience, const pp::ExtArea& area) {
        return BuildRelayClaimSignBytes(audience, claim.account_id, claim.public_key_b64, claim.secret,
                                        claim.certificate_b64, timestamp, area);
      },
      ext);
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", claim.account_id);
  body.set("public_key_b64", claim.public_key_b64);
  body.set("secret", claim.secret);
  body.set("certificate_b64", claim.certificate_b64);
  PutSignedRelayCommand(body, *signed_call);
  const auto answer = transport_->Call(relay_op::kClaim, body);
  if (!answer) {
    return answer.error();
  }
  if (IsOk(*answer)) {
    const auto root = TryParseObject(answer->body);
    const auto relay_id = RelayId::Parse(root ? root->getString("relay_id").value_or("") : std::string());
    auto link = FindRelayLink(root ? root->getString("link").value_or("") : std::string());
    if (!relay_id || relay_id->empty() || !link) {
      return Error("node claim: the node's answer has no relay id and link");
    }
    if (link->peer_id != peer_id_ || link->relay_id != *relay_id) {
      return Error("node claim: the node's link names another node or relay id");
    }
    return NodeClaimResult{.outcome = NodeClaimOutcome::kClaimed, .link = std::move(*link)};
  }
  const std::string code = RelayRefusalCode(answer->body);
  if (code == kAlreadyClaimedCode) {
    return NodeClaimResult{.outcome = NodeClaimOutcome::kAlreadyClaimed};
  }
  if (code == kInvalidClaimSecretCode) {
    return NodeClaimResult{.outcome = NodeClaimOutcome::kInvalidSecret};
  }
  if (code == kInvalidClaimCertificateCode) {
    return NodeClaimResult{.outcome = NodeClaimOutcome::kInvalidCertificate};
  }
  if (code == kBusyCode) {
    const auto root = TryParseObject(answer->body);
    const int64_t retry_s = root ? root->getIf<int64_t>("retry_after_s").value_or(0) : 0;
    return NodeClaimResult{.outcome = NodeClaimOutcome::kBusy, .retry_after_s = retry_s > 0 ? retry_s : 0};
  }
  if (auto typed = NoteRelayRefusal(audience_.get(), answer->status, answer->body)) {
    return *typed;
  }
  return Refused("claim", *answer);
}

Roe<std::optional<NodeRelayLink>> NodeClaimClient::ClaimedBy(const NodeClaimCode& code, const RelayId& relay_id,
                                                             const std::string& account_id, const int64_t now_ms) {
  const auto answer = transport_->Call(relay_op::kRelayIdentity, Object{});
  if (!answer) {
    return answer.error();
  }
  if (!IsOk(*answer)) {
    return Refused("relay_identity", *answer);
  }
  const auto identity = ParseRelayIdentity(answer->body);
  if (!identity) {
    return identity.error();
  }
  if (identity->relay_id != relay_id) {
    return std::optional<NodeRelayLink>(); // another operator set's relay: another account claimed it
  }
  const RelayCertificateCheck check =
      ReceiveRelayCertificateB64(identity->certificate_b64, relay_id, now_ms, kRelayCertificateVersion2);
  if (!check.accepted()) {
    return Error("node claim: the node's certificate does not verify under our relay id (" +
                 std::string(RelayCertificateVerdictName(check.verdict)) + ")");
  }
  if (check.certificate->audience_peer_id != code.peer_id ||
      RelayCertificateOwner(*check.certificate) != std::optional<std::string>(account_id)) {
    return std::optional<NodeRelayLink>();
  }
  return std::optional<NodeRelayLink>(NodeClaimLink(code, relay_id));
}

Roe<std::optional<NodeRelayLink>> NodeClaimClient::ClaimTook(const NodeClaimCode& code, const RelayId& relay_id,
                                                             const std::string& certificate_b64) {
  const auto answer = transport_->Call(relay_op::kRelayIdentity, Object{});
  if (!answer) {
    return answer.error();
  }
  if (!IsOk(*answer)) {
    return Refused("relay_identity", *answer);
  }
  const auto identity = ParseRelayIdentity(answer->body);
  if (!identity) {
    return identity.error();
  }
  const auto theirs = Base64Decode(identity->certificate_b64);
  const auto ours = Base64Decode(certificate_b64);
  if (identity->relay_id != relay_id || !theirs || !ours || *theirs != *ours) {
    return std::optional<NodeRelayLink>();
  }
  return std::optional<NodeRelayLink>(NodeClaimLink(code, relay_id));
}

} // namespace pp::core
