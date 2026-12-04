#include "core/crypto/RelayId.h"

#include "core/crypto/CryptoUtil.h"

#include <algorithm>
#include <cctype>
#include <cstring>

namespace pp::core {

namespace {

constexpr size_t kPrefixLength = sizeof(kRelayIdPrefix) - 1;
constexpr std::string_view kHttpsScheme = "https://";

std::string LowerAscii(std::string_view text) {
  std::string out(text);
  for (char& c : out) {
    c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
  }
  return out;
}

/** The host and port of an origin IsCardRelayOrigin accepts (between the scheme and the path). */
std::string_view Authority(std::string_view origin) {
  const std::string_view rest = origin.substr(kHttpsScheme.size());
  return rest.substr(0, rest.find('/'));
}

/** An authority's port is empty or a number up to 65535, and its host is not empty (`[…]` for an IPv6 address). */
bool WellFormedAuthority(std::string_view authority) {
  if (authority.empty() || authority.find('@') != std::string_view::npos) {
    return false;
  }
  size_t host_end = authority.size();
  if (authority.front() == '[') {
    host_end = authority.find(']');
    if (host_end == std::string_view::npos || host_end < 2) {
      return false;
    }
    ++host_end;
  } else {
    host_end = std::min(authority.find(':'), authority.size());
  }
  if (host_end == 0) {
    return false;
  }
  const std::string_view port = authority.substr(host_end);
  if (port.empty()) {
    return true;
  }
  if (port.front() != ':' || port.size() < 2 || port.size() > 6 ||
      !std::all_of(port.begin() + 1, port.end(), [](char c) { return c >= '0' && c <= '9'; })) {
    return false;
  }
  return std::stoi(std::string(port.substr(1))) <= 65535;
}

} // namespace

std::optional<RelayId> RelayId::FromRaw(const std::span<const uint8_t> raw) {
  if (raw.size() != kRelayIdBytes) {
    return std::nullopt;
  }
  RelayId id;
  std::copy(raw.begin(), raw.end(), id.raw_.begin());
  id.set_ = true;
  return id;
}

std::optional<RelayId> RelayId::Parse(const std::string_view text) {
  if (text.size() != kRelayIdTextLength || text.substr(0, kPrefixLength) != kRelayIdPrefix) {
    return std::nullopt;
  }
  const std::string encoded(text.substr(kPrefixLength));
  const bool url_alphabet = std::all_of(encoded.begin(), encoded.end(), [](const char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
  });
  if (!url_alphabet) {
    return std::nullopt;
  }
  const auto decoded = Base64UrlDecode(encoded);
  if (!decoded || decoded.value().size() != kRelayIdBytes || Base64UrlEncode(decoded.value()) != encoded) {
    return std::nullopt; // 43 characters carry 258 bits: the last one's two spare bits must be zero
  }
  return FromRaw(decoded.value());
}

RelayId RelayId::OfOperatorSet(const std::span<const uint8_t> operator_set) {
  const ByteVector hash = Blake2b256(RelayIdHashInput(operator_set));
  return FromRaw(hash).value_or(RelayId{});
}

std::string RelayId::ToString() const {
  if (!set_) {
    return {};
  }
  return std::string(kRelayIdPrefix) + Base64UrlEncode(RawBytes());
}

bool IsRelayIdForm(const std::string_view text) {
  return RelayId::Parse(text).has_value();
}

ByteVector RelayIdHashInput(const std::span<const uint8_t> operator_set) {
  ByteVector input(kRelayIdDomain, kRelayIdDomain + std::strlen(kRelayIdDomain));
  input.push_back(0x00);
  input.push_back(kRelayIdVersion);
  input.insert(input.end(), operator_set.begin(), operator_set.end());
  return input;
}

bool IsCardRelayOrigin(const std::string& origin) {
  if (origin.size() > kMaxCardRelayOriginBytes || origin.size() <= kHttpsScheme.size() ||
      LowerAscii(std::string_view(origin).substr(0, kHttpsScheme.size())) != kHttpsScheme) {
    return false;
  }
  const bool clean = std::none_of(origin.begin(), origin.end(), [](char c) {
    const auto byte = static_cast<unsigned char>(c);
    return byte <= 0x20 || byte == 0x7f || c == '?' || c == '#' || c == '\\';
  });
  return clean && WellFormedAuthority(Authority(origin));
}

std::string CardRelayOriginKey(std::string_view origin) {
  std::string authority = LowerAscii(Authority(origin));
  if (authority.size() > 4 && authority.ends_with(":443")) {
    authority.resize(authority.size() - 4);
  }
  const std::string_view path = origin.substr(kHttpsScheme.size() + Authority(origin).size());
  return authority + (path.empty() ? std::string("/") : std::string(path));
}

} // namespace pp::core
