#pragma once

#include "core/net/RelayTransport.h"

#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Relay calls over HTTPS: each op a POST to its path under the relay's base URL (`send` → /v1/messages, `poll_inbox` →
 * /v1/inbox/poll, `ack_inbox` → /v1/inbox/ack, `clear_inbox` → /v1/inbox/clear, `stream_history` →
 * /v1/streams/messages/query, `register_start` → /v1/register/start, `register` → /v1/register/finish, `profile` →
 * /v1/profile/nickname, `revoke` → /v1/register/revoke, the receipts' and the store's under /v1/receipts and
 * /v1/store: `store-hold` → /v1/store/hold, and `store-release`, `store-list`, `store-report` alike), with the client
 * header. A poll and a revoke fail fast (10 s, 5 s to connect); the rest take the default timeout.
 */
class HttpRelayTransport : public IRelayTransport {
public:
  /**
   * `public_only`: for a relay a contact's card named, not one of ours. Every request is https to a public address
   * only (checked after DNS, no proxy), and a redirect is never followed.
   */
  explicit HttpRelayTransport(std::string base_url, bool public_only = false);
  Roe<RelayAnswer> Call(std::string_view op, const Object& body) override;

private:
  std::string base_url_;
  bool public_only_ = false;
};

} // namespace pp::core
