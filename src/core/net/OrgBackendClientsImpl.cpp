#include "core/net/OrgBackendClientsImpl.h"
#include "core/tls/RelayClientHeader.h"

#include "core/net/certificate/RelayOrigins.h"

#include "core/base/Diag.h"
#include "common/Utilities.h"
#include "core/crypto/CryptoUtil.h"
#include "common/ValueJson.h"
#include "core/net/HttpBlobClient.h"
#include "core/net/HttpClient.h"
#include "core/net/HttpRelayTransport.h"
#include "core/net/RelayApiSignPayload.h"
#include "core/error/AppError.h"
#include "core/directory/DirectoryCodecs.h"
#include "mesh/types/RelayNames.h"

#include "common/Logger.h"

namespace pp::core {
namespace {
std::string EncodePathSegment(const std::string& value);
/** A lookup the relay answered 404 (`not_registered`); ClassifyPeopleLookupError reads it as not found. */
constexpr const char kAccountNotFound[] = "Account not found";
} // namespace
} // namespace pp::core
#include "core/types/CommonNames.h"

namespace pp::core {

HttpPushDeviceClient::HttpPushDeviceClient(std::string base_url, const bool public_only)
    : base_url_(std::move(base_url)), public_only_(public_only) {}

namespace {

/** A refused registry or device call (RegistryRefusal). */
Error RegistryRefusal(IRelayAudience* audience, const std::string& action, const HttpResponse& response) {
  return RegistryRefusal(audience, action, response.status_code, response.body);
}

} // namespace

Roe<std::string> HttpPushDeviceClient::PostDevice(const char* path, const PushDeviceRegistration& registration,
                                                  const char* last_key, const std::string& last,
                                                  const int64_t timestamp, const RelayCommandBytes& build) {
  if (base_url_.empty()) {
    return Error("Relay base_url not configured");
  }
  auto signed_call = SignRelayCommand(audience_.get(), auth_signer_, timestamp, build);
  if (!signed_call) {
    return signed_call.error();
  }
  Object body;
  body.set("account_id", registration.account_id);
  body.set("platform", registration.platform);
  body.set("device_id", registration.device_id);
  body.set(last_key, last);
  PutSignedRelayCommand(body, *signed_call);
  const auto response =
      HttpClient::Post(base_url_ + path, DumpJson(body), WithRelayClientHeader({{"Content-Type", "application/json"}}),
                       kMaxHttpClientBodyBytes, {}, public_only_);
  if (!response) {
    return response.error();
  }
  if (response.value().status_code < 200 || response.value().status_code >= 300) {
    return RegistryRefusal(audience_.get(), "Device API", response.value());
  }
  return response.value().body;
}

Roe<void> HttpPushDeviceClient::RegisterDevice(const PushDeviceRegistration& registration) {
  const int64_t timestamp = util::NowUnixMs();
  auto answered = PostDevice("/v1/devices/register", registration, "push_token", registration.push_token, timestamp,
                             [&registration, timestamp](const std::string& audience, const pp::ExtArea& ext) {
                               return BuildRelayApiDeviceRegisterSignBytes(
                                   audience, registration.account_id, registration.platform, registration.device_id,
                                   registration.push_token, timestamp, ext);
                             });
  if (!answered) {
    return answered.error();
  }
  const auto root = TryParseObject(*answered);
  std::lock_guard lock(binding_mutex_);
  binding_ids_[registration.device_id] = root ? root->getString("binding_id").value_or("") : std::string();
  return {};
}

Roe<void> HttpPushDeviceClient::UnregisterOnce(const PushDeviceRegistration& registration,
                                               const std::string& binding_id) {
  const int64_t timestamp = util::NowUnixMs();
  auto answered = PostDevice(
      "/v1/devices/unregister", registration, "binding_id", binding_id, timestamp,
      [&registration, &binding_id, timestamp](const std::string& audience, const pp::ExtArea& ext) {
        return BuildRelayApiDeviceUnregisterSignBytes(audience, registration.account_id, registration.platform,
                                                      registration.device_id, binding_id, timestamp, ext);
      });
  if (!answered) {
    return answered.error();
  }
  std::lock_guard lock(binding_mutex_);
  if (const auto it = binding_ids_.find(registration.device_id); it != binding_ids_.end() && it->second == binding_id) {
    binding_ids_.erase(it);
  }
  return {};
}

Roe<void> HttpPushDeviceClient::UnregisterDevice(const PushDeviceRegistration& registration) {
  std::string kept;
  {
    std::lock_guard lock(binding_mutex_);
    if (const auto it = binding_ids_.find(registration.device_id); it != binding_ids_.end()) {
      kept = it->second;
    }
  }
  if (!kept.empty()) {
    auto removed = UnregisterOnce(registration, kept);
    if (removed || AppError::CategoryOf(removed.error()) != ErrorCategory::Auth ||
        static_cast<Err::Auth>(removed.error().code) != Err::Auth::ScopeMismatch) {
      return removed;
    }
  }
  // No binding of ours known, or a newer one there: register (the relay answers the binding it holds now) and remove
  // that one, once.
  if (auto bound = RegisterDevice(registration); !bound) {
    return bound;
  }
  std::string fresh;
  {
    std::lock_guard lock(binding_mutex_);
    fresh = binding_ids_[registration.device_id];
  }
  if (fresh.empty()) {
    return Error("Device API: the relay answered no binding_id");
  }
  return UnregisterOnce(registration, fresh);
}

void DirectoryCardSink::Set(Keep keep) {
  std::lock_guard lock(mutex_);
  keep_ = std::move(keep);
}

void DirectoryCardSink::Give(const std::string& account_id, const Object& card) const {
  std::lock_guard lock(mutex_); // held while it keeps: clearing waits for a card being kept
  if (keep_) {
    keep_(account_id, card);
  }
}

HttpDirectoryClient::HttpDirectoryClient(std::string base_url, const HttpTimeout timeout,
                                         std::shared_ptr<const DirectoryCardSink> cards, const bool public_only)
    : base_url_(std::move(base_url)), timeout_(timeout), cards_(std::move(cards)), public_only_(public_only) {}

namespace {

template <typename Fn>
auto FailoverTry(const std::vector<std::unique_ptr<IDirectoryBackend>>& backends, Fn&& fn)
    -> decltype(fn(*backends.front())) {
  using Result = decltype(fn(*backends.front()));
  if (backends.empty()) {
    return Error("Directory providers empty");
  }
  Result last_error = Error("Directory providers empty");
  for (const std::unique_ptr<IDirectoryBackend>& backend : backends) {
    if (!backend) {
      continue;
    }
    auto result = fn(*backend);
    if (result) {
      return result;
    }
    last_error = result.error();
  }
  return last_error;
}

} // namespace

FailoverDirectoryClient::FailoverDirectoryClient(std::vector<std::unique_ptr<IDirectoryBackend>> backends)
    : backends_(std::move(backends)) {}

Roe<std::vector<DirectoryHit>> FailoverDirectoryClient::SearchPeople(const std::string& query) {
  return FailoverTry(backends_, [&](IDirectoryBackend& client) { return client.SearchPeople(query); });
}

Roe<DirectoryHit> FailoverDirectoryClient::LookupByAccount(const std::string& account_id) {
  return FailoverTry(backends_, [&](IDirectoryBackend& client) { return client.LookupByAccount(account_id); });
}

Roe<std::vector<mesh::MeshNodeHit>> FailoverDirectoryClient::ListMeshNodes() {
  return FailoverTry(backends_, [](IDirectoryBackend& client) { return client.ListMeshNodes(); });
}

Roe<std::vector<DirectoryHit>> HttpDirectoryClient::SearchPeople(const std::string& query) {
  if (base_url_.empty()) {
    return Error("Directory base_url not configured");
  }
  // The relay's directory matches one exact Account ID and nothing else (`users/by-account`; the legacy
  // `GET /search` it replaces matched the same): any other text has no hit there, and is not sent.
  if (query.rfind("account:", 0) != 0) {
    return std::vector<DirectoryHit>{};
  }
  auto hit = LookupByAccount(query);
  if (!hit) {
    if (hit.error().message == kAccountNotFound) {
      return std::vector<DirectoryHit>{}; // not registered there, or expired: no hit
    }
    return hit.error();
  }
  if (hit->entity_kind == "mesh_node") {
    return std::vector<DirectoryHit>{}; // a search finds people; nodes are listed by mesh/nodes
  }
  return std::vector<DirectoryHit>{std::move(*hit)};
}

namespace {

std::string EncodePathSegment(const std::string& value) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(value.size() * 3);
  for (const unsigned char c : value) {
    const bool unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                            c == '_' || c == '.' || c == '~';
    if (unreserved) {
      out.push_back(static_cast<char>(c));
    } else {
      out.push_back('%');
      out.push_back(kHex[c >> 4]);
      out.push_back(kHex[c & 0x0F]);
    }
  }
  return out;
}

} // namespace

/** What a mesh_node runs, at the top level of register/finish and of a /v1/mesh/nodes row. */
static void ApplyNodeClaims(Object& body, const RegistrationPublishOpts& publish) {
  if (publish.amp_wire > 0) {
    body.set("amp_wire", static_cast<int64_t>(publish.amp_wire));
  }
  if (!publish.node_version.empty()) {
    body.set("node_version", publish.node_version);
  }
  if (!publish.features.empty()) {
    std::vector<Value> features;
    for (const std::string& f : publish.features) {
      features.emplace_back(f);
    }
    body.set("features", makeArray(std::move(features)));
  }
}

void ApplyRegistrationPublishOpts(Object& body, const RegistrationPublishOpts& publish) {
  if (!publish.entity_kind.empty()) {
    body.set("entity_kind", publish.entity_kind);
  }
  if (publish.has_capabilities) {
    Object caps;
    caps.set("circuit_relay", publish.capabilities.circuit_relay);
    caps.set("media_relay", publish.capabilities.media_relay);
    caps.set("dht", publish.capabilities.dht);
    caps.set("ledger_gateway", publish.capabilities.ledger_gateway);
    body.set("capabilities", std::move(caps));
  }
  ApplyNodeClaims(body, publish);
}

Roe<DirectoryHit> HttpDirectoryClient::LookupByAccount(const std::string& account_id) {
  if (base_url_.empty()) {
    return Error("Directory base_url not configured");
  }
  if (account_id.rfind("account:", 0) != 0) {
    return Error("account_id must start with account:");
  }
  const std::string url = base_url_ + "/v1/users/by-account/" + EncodePathSegment(account_id);
  const auto response = HttpClient::Get(url, WithRelayClientHeader(), kMaxHttpClientBodyBytes, timeout_, public_only_);
  if (!response) {
    return response.error();
  }
  if (response.value().status_code == 404) {
    return Error(kAccountNotFound); // `not_registered`: not on this relay, or expired
  }
  if (response.value().status_code < 200 || response.value().status_code >= 300) {
    return Error("Directory lookup failed with status " + std::to_string(response.value().status_code));
  }

  auto root = TryParseObject(response.value().body);
  if (!root || root->getString("account_id").value_or("") != account_id) {
    return Error("Invalid account lookup JSON"); // the row must be the account asked for
  }
  if (const Object* card = root->getObject("account_card"); card && cards_) {
    cards_->Give(account_id, *card); // the account's own word on its relays and price, kept once it verifies
  }
  return DirectoryHitFromJson(*root);
}

Roe<std::optional<StoredAccountRow>> LookupStoredAccount(const std::string& relay_base_url,
                                                         const std::string& account_id, const bool public_only) {
  if (relay_base_url.empty() || account_id.rfind("account:", 0) != 0) {
    return Error("Stored account lookup: no relay or no Account ID");
  }
  if (public_only && !IsPublicRelayOrigin(relay_base_url)) {
    return Error("Stored account lookup: the relay is not on a public host");
  }
  const auto response = HttpClient::Get(relay_base_url + "/v1/users/by-account/" + EncodePathSegment(account_id),
                                        WithRelayClientHeader(), kMaxHttpClientBodyBytes, {}, public_only);
  if (!response) {
    return response.error();
  }
  if (response.value().status_code == 404) {
    return std::optional<StoredAccountRow>{}; // not registered there
  }
  if (response.value().status_code < 200 || response.value().status_code >= 300) {
    return Error("Stored account lookup failed with status " + std::to_string(response.value().status_code));
  }
  auto root = TryParseObject(response.value().body);
  if (!root || root->getString("account_id").value_or("") != account_id) {
    return Error("Invalid account lookup JSON"); // the row must be the account asked for
  }
  StoredAccountRow row{.hit = DirectoryHitFromJson(*root)};
  if (const Object* card = root->getObject("account_card")) {
    row.card = *card;
  }
  return std::optional<StoredAccountRow>(std::move(row));
}

Roe<std::optional<Object>> FetchStoredAccountCard(const std::string& relay_base_url, const std::string& account_id,
                                                  const bool public_only) {
  auto row = LookupStoredAccount(relay_base_url, account_id, public_only);
  if (!row) {
    return row.error();
  }
  return *row && (*row)->card ? std::optional<Object>((*row)->card) : std::optional<Object>{};
}

namespace {

/**
 * A node's devices as the mesh reads them (the node list is the mesh's): its relays kept by the mesh's own rule for the
 * relays a host names (mesh/types/RelayNames.h), not the people codec's bound.
 */
void ParseMeshNodeEndpoints(const Array& arr, std::vector<mesh::DirectoryEndpoint>& endpoints) {
  for (const Value& item_value : arr.elements) {
    const Object* item = asObject(item_value);
    if (!item) {
      continue;
    }
    mesh::DirectoryEndpoint endpoint;
    if (auto peer_id = item->getString("peer_id")) {
      endpoint.peer_id = *peer_id;
    }
    if (const Array* multiaddrs = item->getArray("multiaddrs")) {
      ParseMultiaddrsArray(*multiaddrs, endpoint.multiaddrs);
    }
    if (auto updated = item->getIf<int64_t>("updated_at")) {
      endpoint.updated_at = *updated;
    }
    if (const Array* relays = item->getArray("relays")) {
      std::vector<std::string> named;
      ParseMultiaddrsArray(*relays, named);
      endpoint.relays = mesh::NamedRelays(named, endpoint.peer_id);
    }
    if (!endpoint.peer_id.empty()) {
      endpoints.push_back(std::move(endpoint));
    }
  }
}

} // namespace

Roe<std::vector<mesh::MeshNodeHit>> MeshNodeHitsFromDirectoryJson(const std::string& json) {
  auto root = TryParseObject(json);
  if (!root) {
    return Error("Invalid mesh nodes JSON");
  }
  const Array* nodes = root->getArray("nodes");
  if (!nodes) {
    return Error("Invalid mesh nodes JSON (missing nodes)");
  }
  std::vector<mesh::MeshNodeHit> out;
  out.reserve(nodes->elements.size());
  for (const Value& item : nodes->elements) {
    const Object* obj = asObject(item);
    if (!obj) {
      continue;
    }
    mesh::MeshNodeHit hit;
    if (auto account = obj->getString("account_id")) {
      hit.account_id = *account;
    }
    if (hit.account_id.empty()) {
      continue;
    }
    if (auto nick = obj->getString("nickname")) {
      hit.nickname = *nick;
    }
    if (auto expires = obj->getString("expires_at")) {
      hit.expires_at = *expires;
    }
    if (auto kind = obj->getString("entity_kind")) {
      hit.entity_kind = *kind;
    }
    if (hit.entity_kind.empty()) {
      hit.entity_kind = "mesh_node";
    }
    if (auto seq = obj->getIf<int64_t>("seq")) {
      hit.seq = *seq;
    }
    DirectoryRowKeyFields keys = ReadDirectoryRowKeys(*obj); // the mesh's shape rule: drop malformed, flag unknown
    hit.signing_public_key_b64 = std::move(keys.signing_public_key_b64);
    hit.kem_public_key_b64 = std::move(keys.kem_public_key_b64);
    hit.kem_binding_b64 = std::move(keys.kem_binding_b64);
    hit.keys_update_needed = keys.keys_update_needed;
    if (const Object* caps = obj->getObject("capabilities")) {
      if (auto circuit = caps->getIf<bool>("circuit_relay")) {
        hit.capabilities.circuit_relay = *circuit;
      }
      if (auto media = caps->getIf<bool>("media_relay")) {
        hit.capabilities.media_relay = *media;
      }
      if (auto dht = caps->getIf<bool>("dht")) {
        hit.capabilities.dht = *dht;
      }
      if (auto ledger = caps->getIf<bool>("ledger_gateway")) {
        hit.capabilities.ledger_gateway = *ledger;
      }
    }
    if (auto wire = obj->getIf<int64_t>("amp_wire"); wire && *wire > 0 && *wire < 16) {
      hit.amp_wire = static_cast<int>(*wire);
    }
    if (auto version = obj->getString("node_version")) {
      hit.node_version = *version;
    }
    if (const Array* features = obj->getArray("features")) {
      for (const Value& f : features->elements) {
        if (auto s = asString(f)) {
          hit.features.push_back(*s);
        }
      }
    }
    if (const Array* endpoints = obj->getArray("endpoints")) {
      ParseMeshNodeEndpoints(*endpoints, hit.endpoints);
    }
    out.push_back(std::move(hit));
  }
  return out;
}

Roe<std::vector<mesh::MeshNodeHit>> HttpDirectoryClient::ListMeshNodes() {
  if (base_url_.empty()) {
    return Error("Directory base_url not configured");
  }
  const auto response =
      HttpClient::Get(base_url_ + "/v1/mesh/nodes", WithRelayClientHeader(), kMaxHttpClientBodyBytes, {}, public_only_);
  if (!response) {
    return response.error();
  }
  if (response.value().status_code < 200 || response.value().status_code >= 300) {
    return Error("Mesh nodes list failed with status " + std::to_string(response.value().status_code));
  }
  return MeshNodeHitsFromDirectoryJson(response.value().body);
}

HttpRegistrationClient::HttpRegistrationClient(std::string base_url, const bool public_only)
    : RelayRegistrationClient(std::make_shared<HttpRelayTransport>(base_url, public_only)),
      base_url_(std::move(base_url)),
      public_only_(public_only) {}

Roe<RegistrationStartResult> HttpRegistrationClient::StartRegistration(
    const std::string& public_key_b64, const std::string& nickname, const std::string& kem_public_key_b64,
    const std::string& peer_id, const std::vector<std::string>& multiaddrs, const RegistrationPublishOpts& publish) {
  if (base_url_.empty()) {
    return Error("Registration base_url not configured");
  }
  return RelayRegistrationClient::StartRegistration(public_key_b64, nickname, kem_public_key_b64, peer_id, multiaddrs,
                                                    publish);
}

Roe<RegistrationResult> HttpRegistrationClient::FinishRegistration(
    const std::string& challenge, const std::string& public_key_b64, const std::string& nickname,
    const SignedRelayCommand& signed_finish, const std::string& kem_public_key_b64, const std::string& kem_binding_b64,
    const std::string& peer_id, const std::vector<std::string>& multiaddrs, const RegistrationPublishOpts& publish) {
  if (base_url_.empty()) {
    return Error("Registration base_url not configured");
  }
  return RelayRegistrationClient::FinishRegistration(challenge, public_key_b64, nickname, signed_finish,
                                                     kem_public_key_b64, kem_binding_b64, peer_id, multiaddrs, publish);
}

Roe<RegistrationResult> HttpRegistrationClient::UpdateNickname(const std::string& new_nickname,
                                                               const SignedRelayCommand& signed_update,
                                                               const std::string& account_id) {
  if (base_url_.empty()) {
    return Error("Registration base_url not configured");
  }
  return RelayRegistrationClient::UpdateNickname(new_nickname, signed_update, account_id);
}

Roe<void> HttpRegistrationClient::RevokeRegistration(const std::string& account_id, const std::string& registration_id,
                                                     const SignedRelayCommand& signed_revoke) {
  if (base_url_.empty()) {
    return Error("Registration base_url not configured");
  }
  return RelayRegistrationClient::RevokeRegistration(account_id, registration_id, signed_revoke);
}

void HttpRegistrationClient::SetLlmTokenUrl(std::string url) {
  std::lock_guard lock(llm_token_url_mutex_);
  llm_token_url_ = std::move(url);
}

std::string HttpRegistrationClient::LlmTokenUrl() const {
  std::lock_guard lock(llm_token_url_mutex_);
  return llm_token_url_;
}

Roe<LlmTokenRenewal> HttpRegistrationClient::RenewLlmToken(const std::string& account_id,
                                                           const SignedRelayCommand& signed_renew) {
  std::string token_url = LlmTokenUrl();
  while (!token_url.empty() && token_url.back() == '/') {
    token_url.pop_back();
  }
  if (token_url.empty()) {
    // The backend names no token service: nothing is sent, and never to this relay's origin or another backend's.
    return Error("LLM token service not configured");
  }
  Object body;
  body.set("account_id", account_id);
  PutSignedRelayCommand(body, signed_renew);
  const auto response = HttpClient::Post(token_url + "/token/renew", DumpJson(body),
                                         WithRelayClientHeader({{"Content-Type", "application/json"}}),
                                         kMaxHttpClientBodyBytes, {}, public_only_);
  if (!response) {
    return response.error();
  }
  if (response.value().status_code < 200 || response.value().status_code >= 300) {
    return RegistryRefusal(Audience(), "LLM token renew", response.value());
  }
  auto root = TryParseObject(response.value().body);
  auto token = root ? root->getString("llm_token") : std::nullopt;
  if (!token || token->empty()) {
    return Error("Invalid LLM token renew JSON");
  }
  return LlmTokenRenewal{.llm_token = SecretText(*token),
                         .llm_token_expires_at = root->getString("llm_token_expires_at").value_or("")};
}

HttpClientCompatClient::HttpClientCompatClient(std::string base_url, const bool public_only)
    : base_url_(std::move(base_url)), public_only_(public_only) {}

Roe<ClientCompatDocument> HttpClientCompatClient::Fetch() {
  if (base_url_.empty()) {
    return Error("client-compat base_url not configured");
  }
  const auto response = HttpClient::Get(base_url_ + "/v1/client-compat", WithRelayClientHeader(),
                                        kMaxHttpClientBodyBytes, {}, public_only_);
  if (!response) {
    return response.error();
  }
  if (response.value().status_code < 200 || response.value().status_code >= 300) {
    return Error("client-compat fetch failed with status " + std::to_string(response.value().status_code));
  }
  return ParseClientCompatDocument(response.value().body);
}

} // namespace pp::core
