#include "core/net/RelayLink.h"

#include "core/net/internal/RelayLocator.h"

#include "core/crypto/CryptoUtil.h"
#include "core/crypto/PeerIdForm.h"

#include <algorithm>
#include <cctype>
#include <string_view>
#include "common/ValueJson.h"

namespace pp::core {

namespace {

constexpr std::string_view kP2pPart = "/p2p/";

bool IsBase64UrlChar(const char c) {
  return std::isalnum(static_cast<unsigned char>(c)) != 0 || c == '-' || c == '_';
}

Value StringArray(const std::vector<std::string>& items) {
  std::vector<Value> values;
  values.reserve(items.size());
  for (const std::string& item : items) {
    values.push_back(Value(item));
  }
  return ArrayValue(std::move(values));
}

} // namespace

namespace relay_locator {

Roe<Object> Find(const std::string& text, const std::string_view prefix, const std::string_view what) {
  const size_t at = text.find(prefix);
  if (at == std::string::npos) {
    return Error("No " + std::string(what));
  }
  const size_t start = at + prefix.size();
  size_t end = start;
  while (end < text.size() && IsBase64UrlChar(text[end])) {
    ++end;
  }
  auto bytes = Base64UrlDecode(text.substr(start, end - start));
  if (!bytes || bytes->size() > kMaxRelayLinkJsonBytes) {
    return Error(std::string(what) + " does not decode");
  }
  auto json = TryParseObject(std::string(bytes->begin(), bytes->end()));
  if (!json) {
    return Error(std::string(what) + " is not JSON");
  }
  return std::move(*json);
}

std::vector<std::string> Strings(const Object& json, const std::string_view key) {
  std::vector<std::string> out;
  if (const Array* items = json.getArray(std::string(key))) {
    for (const Value& item : items->elements) {
      if (auto text = asString(item)) {
        out.push_back(*text);
      }
    }
  }
  return out;
}

Roe<std::string> Write(const std::string_view prefix, Object json, const std::vector<std::string>& relays,
                       const std::vector<std::string>& addrs, const RelayLinkForm form, const std::string_view what) {
  const bool qr = form == RelayLinkForm::kQr;
  const size_t max_relays = qr ? kMaxRelayLinkQrRelays : kMaxRelayLinkRelays;
  const size_t max_addrs = qr ? kMaxRelayLinkQrAddrs : kMaxRelayLinkAddrs;
  if (!relays.empty()) {
    json.set("relays", StringArray({relays.begin(), relays.begin() + std::min(relays.size(), max_relays)}));
  }
  // Relays first (a relayed node's only way in), then each address only while the JSON stays within the bound.
  std::vector<std::string> written_addrs;
  json.set("addrs", StringArray(written_addrs));
  std::string text = DumpJson(json);
  if (text.size() > kMaxRelayLinkJsonBytes) {
    return Error(std::string(what) + ": over 1536 bytes of JSON");
  }
  for (const std::string& addr : addrs) {
    if (written_addrs.size() == max_addrs) {
      break;
    }
    written_addrs.push_back(addr);
    json.set("addrs", StringArray(written_addrs));
    std::string fuller = DumpJson(json);
    if (fuller.size() > kMaxRelayLinkJsonBytes) {
      written_addrs.pop_back();
      break;
    }
    text = std::move(fuller);
  }
  return std::string(prefix) + Base64UrlEncode(ByteVector(text.begin(), text.end()));
}

} // namespace relay_locator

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

std::vector<std::string> RelayLinkRelays(const std::string& peer_id, const std::vector<std::string>& relays) {
  std::vector<std::string> out;
  for (const std::string& relay : relays) {
    if (out.size() == kMaxRelayLinkRelays) {
      break;
    }
    if (relay == peer_id || !IsMlDsaPeerIdForm(relay) || std::find(out.begin(), out.end(), relay) != out.end()) {
      continue;
    }
    out.push_back(relay);
  }
  return out;
}

Roe<std::string> EncodeRelayLink(const NodeRelayLink& link, const RelayLinkForm form) {
  if (link.peer_id.empty() || link.relay_id.empty()) {
    return Error("relay link: a PeerId and a relay id are required");
  }
  Object json;
  json.set("peer_id", link.peer_id);
  json.set("relay_id", link.relay_id.ToString());
  return relay_locator::Write(kRelayLinkPrefix, std::move(json), RelayLinkRelays(link.peer_id, link.relays),
                              RelayDialHints(link.peer_id, link.addrs), form, "relay link");
}

Roe<NodeRelayLink> FindRelayLink(const std::string& text) {
  auto json = relay_locator::Find(text, kRelayLinkPrefix, "Relay link");
  if (!json) {
    return json.error();
  }
  NodeRelayLink link;
  link.peer_id = json->getString("peer_id").value_or("");
  const auto relay_id = RelayId::Parse(json->getString("relay_id").value_or(""));
  if (link.peer_id.empty() || !relay_id || relay_id->empty()) {
    return Error("Relay link names no relay");
  }
  link.relay_id = *relay_id;
  link.addrs = RelayDialHints(link.peer_id, relay_locator::Strings(*json, "addrs"));
  link.relays = RelayLinkRelays(link.peer_id, relay_locator::Strings(*json, "relays"));
  return link;
}

} // namespace pp::core
