#include "core/net/RelayLink.h"

#include "core/crypto/CryptoUtil.h"

#include <cctype>
#include <string_view>
#include "common/ValueJson.h"

namespace pp::core {

namespace {

constexpr std::string_view kP2pPart = "/p2p/";

bool IsBase64UrlChar(const char c) {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '-' || c == '_';
}

} // namespace

std::vector<std::string> RelayDialHints(const std::string& peer_id, const std::vector<std::string>& hints) {
  std::vector<std::string> out;
  for (const std::string& hint : hints) {
    if (out.size() == kMaxRelayLinkAddrs) {
      break;
    }
    std::string dialled = hint;
    const size_t at = hint.rfind(kP2pPart);
    if (at == std::string::npos) {
      dialled += std::string(kP2pPart) + peer_id;
    } else if (hint.compare(at + kP2pPart.size(), std::string::npos, peer_id) != 0) {
      continue; // another relay's address
    }
    if (hint.empty() || dialled.size() > kMaxRelayLinkAddrBytes) {
      continue;
    }
    out.push_back(std::move(dialled));
  }
  return out;
}

Roe<std::string> EncodeRelayLink(const NodeRelayLink& link) {
  if (link.peer_id.empty() || link.relay_id.empty()) {
    return Error("relay link: a PeerId and a relay id are required");
  }
  Object json;
  json.set("peer_id", link.peer_id);
  json.set("relay_id", link.relay_id.ToString());
  std::vector<Value> addrs;
  for (const std::string& addr : RelayDialHints(link.peer_id, link.addrs)) {
    addrs.push_back(Value(addr));
  }
  json.set("addrs", ArrayValue(std::move(addrs)));
  const std::string text = DumpJson(json);
  if (text.size() > kMaxRelayLinkJsonBytes) {
    return Error("relay link: over 1536 bytes of JSON");
  }
  return std::string(kRelayLinkPrefix) + Base64UrlEncode(ByteVector(text.begin(), text.end()));
}

Roe<NodeRelayLink> FindRelayLink(const std::string& text) {
  const size_t at = text.find(kRelayLinkPrefix);
  if (at == std::string::npos) {
    return Error("No relay link");
  }
  const size_t start = at + std::string_view(kRelayLinkPrefix).size();
  size_t end = start;
  while (end < text.size() && IsBase64UrlChar(text[end])) {
    ++end;
  }
  auto bytes = Base64UrlDecode(text.substr(start, end - start));
  if (!bytes || bytes->size() > kMaxRelayLinkJsonBytes) {
    return Error("Relay link does not decode");
  }
  auto json = TryParseObject(std::string(bytes->begin(), bytes->end()));
  if (!json) {
    return Error("Relay link is not JSON");
  }
  NodeRelayLink link;
  link.peer_id = json->getString("peer_id").value_or("");
  const auto relay_id = RelayId::Parse(json->getString("relay_id").value_or(""));
  if (link.peer_id.empty() || !relay_id || relay_id->empty()) {
    return Error("Relay link names no relay");
  }
  link.relay_id = *relay_id;
  std::vector<std::string> hints;
  if (const Array* addrs = json->getArray("addrs")) {
    for (const Value& item : addrs->elements) {
      if (auto addr = asString(item)) {
        hints.push_back(*addr);
      }
    }
  }
  link.addrs = RelayDialHints(link.peer_id, hints);
  return link;
}

} // namespace pp::core
