#include "core/people/RegistrationStatus.h"

#include "core/base/Iso8601.h"
#include "common/Utilities.h"
#include "core/types/CommonNames.h"

#include <cctype>
#include <cstdio>
#include <ctime>
#include <optional>

namespace pp::core {

namespace {

constexpr int64_t kExpiringSoonWindowMs = 14LL * 24 * 60 * 60 * 1000;
constexpr const char kExpiredEpochIso[] = "1970-01-01T00:00:00.000Z";

int64_t ResolveNowMs(int64_t now_ms) {
  return now_ms > 0 ? now_ms : util::NowUnixMs();
}

} // namespace

std::string NormalizeRegistrationBackend(const std::string& url) {
  size_t begin = 0;
  size_t end = url.size();
  while (begin < end && std::isspace(static_cast<unsigned char>(url[begin]))) {
    ++begin;
  }
  while (end > begin && (std::isspace(static_cast<unsigned char>(url[end - 1])) || url[end - 1] == '/')) {
    --end;
  }
  std::string out = url.substr(begin, end - begin);
  const size_t scheme_end = out.find("://");
  const size_t host_begin = scheme_end == std::string::npos ? 0 : scheme_end + 3;
  const size_t host_end = out.find('/', host_begin);
  for (size_t i = 0; i < (host_end == std::string::npos ? out.size() : host_end); ++i) {
    out[i] = static_cast<char>(std::tolower(static_cast<unsigned char>(out[i])));
  }
  return out;
}

bool RegisteredAtBackend(const LocalIdentity& identity, const std::string& backend_url) {
  const std::string current = NormalizeRegistrationBackend(backend_url);
  return current.empty() || identity.registered_backend_url == current;
}

RegistrationStatus ClassifyRegistration(const LocalIdentity& identity, int64_t now_ms, const std::string& backend_url) {
  if (!identity.registered) {
    return RegistrationStatus::Unregistered;
  }
  if (!RegisteredAtBackend(identity, backend_url)) {
    return RegistrationStatus::WrongBackend;
  }
  const int64_t now = ResolveNowMs(now_ms);
  if (identity.registration_expires_at.empty()) {
    return RegistrationStatus::Expired;
  }
  const auto expires_ms = ParseIso8601UnixMs(identity.registration_expires_at);
  if (!expires_ms) {
    return RegistrationStatus::Expired;
  }
  if (*expires_ms <= now) {
    return RegistrationStatus::Expired;
  }
  if (*expires_ms - now <= kExpiringSoonWindowMs) {
    return RegistrationStatus::ExpiringSoon;
  }
  return RegistrationStatus::Active;
}

bool ShouldRenewRegistration(const LocalIdentity& identity, int64_t now_ms, const std::string& backend_url) {
  const RegistrationStatus status = ClassifyRegistration(identity, now_ms, backend_url);
  if (status == RegistrationStatus::ExpiringSoon) {
    return ResolveNowMs(now_ms) >= identity.registration_unmoved_retry_at;
  }
  return status == RegistrationStatus::Expired || status == RegistrationStatus::WrongBackend;
}

bool BackendLlmTokenRenewDue(const LocalIdentity& identity, const int64_t now_ms) {
  if (identity.backend_llm_api_key.empty()) {
    return false;
  }
  const auto expires_ms = ParseIso8601UnixMs(identity.backend_llm_token_expires_at);
  return !expires_ms || *expires_ms - ResolveNowMs(now_ms) <= kBackendLlmTokenRenewWindowMs;
}

bool ShouldPublishKemBinding(const LocalIdentity& identity) {
  return identity.registered && !identity.kem_binding_published;
}

std::string RegistrationStatusLabel(RegistrationStatus status) {
  switch (status) {
    case RegistrationStatus::Unregistered:
      return "not registered";
    case RegistrationStatus::Active:
      return "active";
    case RegistrationStatus::ExpiringSoon:
      return "expiring soon";
    case RegistrationStatus::Expired:
      return "expired";
    case RegistrationStatus::WrongBackend:
      return "needs renewal";
  }
  return "not registered";
}

std::string RegistrationActionLabel(RegistrationStatus status) {
  switch (status) {
    case RegistrationStatus::Unregistered:
      return "Register on network";
    case RegistrationStatus::Active:
    case RegistrationStatus::ExpiringSoon:
    case RegistrationStatus::Expired:
    case RegistrationStatus::WrongBackend:
      return "Renew registration";
  }
  return "Register on network";
}

void MarkRegistrationExpired(LocalIdentity& identity) {
  identity.registration_expires_at = kExpiredEpochIso;
}

} // namespace pp::core
