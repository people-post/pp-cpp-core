#include "core/net/NodeClaimCode.h"

#include "core/net/internal/RelayLocator.h"

#include "core/crypto/CryptoUtil.h"

#include <sodium.h>

#include <utility>
#include "common/ValueJson.h"

namespace pp::core {

std::string NewNodeClaimSecret() {
  ByteVector secret(kNodeClaimSecretBytes);
  randombytes_buf(secret.data(), secret.size());
  return Base64UrlEncode(secret);
}

bool IsNodeClaimSecret(const std::string& secret) {
  const auto bytes = Base64UrlDecode(secret);
  return bytes && bytes->size() == kNodeClaimSecretBytes && Base64UrlEncode(*bytes) == secret;
}

Roe<std::string> EncodeNodeClaimCode(const NodeClaimCode& code, const RelayLinkForm form) {
  if (code.peer_id.empty()) {
    return Error("claim code: a PeerId is required");
  }
  if (!IsNodeClaimSecret(code.secret)) {
    return Error("claim code: the secret is not 16 bytes of base64url");
  }
  Object json;
  json.set("peer_id", code.peer_id);
  json.set("secret", code.secret);
  return relay_locator::Write(kNodeClaimPrefix, std::move(json), RelayLinkRelays(code.peer_id, code.relays),
                              RelayDialHints(code.peer_id, code.addrs), form, "claim code");
}

Roe<NodeClaimCode> FindNodeClaimCode(const std::string& text) {
  auto json = relay_locator::Find(text, kNodeClaimPrefix, "Claim code");
  if (!json) {
    return json.error();
  }
  NodeClaimCode code;
  code.peer_id = json->getString("peer_id").value_or("");
  if (code.peer_id.empty()) {
    return Error("Claim code names no node");
  }
  code.secret = json->getString("secret").value_or("");
  if (!IsNodeClaimSecret(code.secret)) {
    return Error("Claim code has no claim secret");
  }
  code.addrs = RelayDialHints(code.peer_id, relay_locator::Strings(*json, "addrs"));
  code.relays = RelayLinkRelays(code.peer_id, relay_locator::Strings(*json, "relays"));
  return code;
}

NodeRelayLink NodeClaimLink(const NodeClaimCode& code, const RelayId& relay_id) {
  return NodeRelayLink{.peer_id = code.peer_id, .relay_id = relay_id, .addrs = code.addrs, .relays = code.relays};
}

} // namespace pp::core
