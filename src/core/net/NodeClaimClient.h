#pragma once

#include "core/net/NodeClaimCode.h"
#include "core/net/RelayAudience.h"
#include "core/net/RelayLink.h"
#include "core/net/RelayTransport.h"
#include "core/people/card/Card.h"

#include "common/Error.h"
#include "common/ExtArea.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/** The node's request card (`claim_request`): its name and its one signed `relay-host` entry. */
struct NodeClaimRequest {
  std::string name;
  CardRelayHost host;
};

/** What the claim is, as the app made it (pp-specs CLAIM.md § `claim`). */
struct NodeClaim {
  /** The claiming account, `account:…`: the owner the certificate names. */
  std::string account_id;
  /** The account's typed ML-DSA public key, standard base64: its hash is `account_id`, and it signs the call. */
  std::string public_key_b64;
  /** The claim code's secret, as written in the code. */
  std::string secret;
  /** The relay certificate the app signed for the node, standard base64. */
  std::string certificate_b64;
};

enum class NodeClaimOutcome {
  /** The node took the certificate: NodeClaimResult::link is its link. */
  kClaimed,
  /** `already_claimed`: the node has an owner. Ask ClaimedBy whether it is this account (a lost answer). */
  kAlreadyClaimed,
  /** `invalid_claim_secret`: the code is old or wrong; read the code the node shows now. */
  kInvalidSecret,
  /** `invalid_claim_certificate`: the certificate does not certify this node for this account (a client defect). */
  kInvalidCertificate,
  /** `busy`: asked too often; again after NodeClaimResult::retry_after_s when it is above 0. */
  kBusy,
};

struct NodeClaimResult {
  NodeClaimOutcome outcome = NodeClaimOutcome::kClaimed;
  /** kClaimed: the node's link, naming the PeerId asked and the relay id answered. */
  NodeRelayLink link;
  /** kBusy: the node's `retry_after_s` (0: none given). */
  int64_t retry_after_s = 0;
};

/**
 * Claiming a new node (pp-specs CLAIM.md), the app's side, over a transport to the node's PeerId (Amp's
 * `/pp/rpc/relay/1.0.0`: the claim calls have no HTTPS path). `peer_id` is the one the claim code names and the Amp
 * session proved: the audience the claim is signed for, as the node has no certificate yet. Blocking: a worker thread.
 */
class NodeClaimClient {
public:
  NodeClaimClient(std::shared_ptr<IRelayTransport> transport, std::string peer_id);

  /**
   * `claim_request`: the node's request card, read at `now_ms` as an operator reads a request: exactly one signed
   * `relay-host` entry, which checks out (VerifyCardRelayHost) and names `peer_id`.
   */
  Roe<NodeClaimRequest> RequestCard(int64_t now_ms);

  /**
   * `claim`, signed by `sign` (the account key) at `timestamp`: the outcome of each refusal CLAIM.md names; an error
   * for no answer, any other refusal (NoteRelayRefusal's typed ones first), or a claimed answer whose link does not
   * read or names another node or relay id.
   */
  Roe<NodeClaimResult> Claim(const NodeClaim& claim, const RelayAuthSigner& sign, int64_t timestamp,
                             const pp::ExtArea& ext = {});

  /**
   * After kAlreadyClaimed (CLAIM.md § A lost answer): asks the node's `relay_identity`, and answers the node's link,
   * built from `code` (NodeClaimLink), when the claim took: the node is `relay_id` (the app's own operator set), its
   * certificate verifies under it at `now_ms` (version 2), certifies `code`'s PeerId and names `account_id` as its
   * `owner`. Nullopt when the node is another relay id or has another owner (another account claimed it first). An
   * error when there is no identity to read, or its certificate does not verify under `relay_id`.
   *
   * It compares what the certificate says, not its bytes: an app that restarted after a lost answer has signed a new
   * certificate since, with other bytes, and the claim is still its own.
   */
  Roe<std::optional<NodeRelayLink>> ClaimedBy(const NodeClaimCode& code, const RelayId& relay_id,
                                              const std::string& account_id, int64_t now_ms);

  /**
   * Deprecated: use ClaimedBy. The same check by the certificate's bytes (`certificate_b64`, the one the app sent),
   * which an app that restarted after a lost answer no longer holds.
   */
  Roe<std::optional<NodeRelayLink>> ClaimTook(const NodeClaimCode& code, const RelayId& relay_id,
                                              const std::string& certificate_b64);

private:
  std::shared_ptr<IRelayTransport> transport_;
  std::string peer_id_;
  std::shared_ptr<FixedRelayAudience> audience_;
};

} // namespace pp::core
