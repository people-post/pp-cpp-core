#pragma once

#include "core/net/HttpClient.h"

#include "common/Error.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>

namespace pp::core {

/** One request of HttpTransfers. */
struct HttpTransferRequest {
  /** The caller's name for it, given back with its result. */
  uint64_t tag = 0;
  /** "GET", "POST" or "PUT". */
  std::string method;
  std::string url;
  /** Null: no body. */
  std::shared_ptr<const std::string> body;
  std::map<std::string, std::string> headers;
  /** The longest answer taken; a longer one ends as kTooLong. */
  size_t max_response_bytes = kMaxHttpClientBodyBytes;
  /** https to public addresses only, checked at connect (HttpClient's `restrict_to_public_https`). */
  bool restrict_to_public_https = false;
};

/** How one request ended. */
struct HttpTransferResult {
  enum class Ended {
    /** An answer came: `status_code` and `body` (a redirect is never followed: a 3xx is the answer). */
    kAnswered,
    /**
     * The answer was longer than `max_response_bytes`: it was cut off. `status_code` is the answer's and `body` what
     * was taken of it, no more than `max_response_bytes`.
     */
    kTooLong,
    /** Nothing connected, and the public-address check refused at least one address the host gave. */
    kAddressRefused,
    /** No answer: `error`. */
    kFailed,
  };
  uint64_t tag = 0;
  Ended ended = Ended::kFailed;
  long status_code = 0;
  std::string body;
  std::optional<Error> error;
  /** When it ended, on the clock HttpTransfers was given. */
  int64_t ended_ms = 0;
};

/**
 * Several requests at once on the caller's thread (curl's multi interface), each ending on its own: results come in
 * the order the requests end, stamped with the time they ended. No total time limit: a request fails when it connects
 * slowly or moves too few bytes for too long (as PutFile and GetToFile). Destroying it ends every request still
 * running at once. TLS and the proxy rules are HttpClient's; POST and PUT carry `x-amz-content-sha256` when
 * SendContentSha256 is on. Not thread-safe: one thread uses it.
 */
class HttpTransfers {
public:
  /** `now_ms`: the clock results are stamped on. */
  explicit HttpTransfers(std::function<int64_t()> now_ms);
  ~HttpTransfers();
  HttpTransfers(const HttpTransfers&) = delete;
  HttpTransfers& operator=(const HttpTransfers&) = delete;

  void Start(HttpTransferRequest request);
  /** Requests started whose results have not been taken. */
  size_t Pending() const;
  /** The next result, waiting at most `wait` for one; nullopt when none came in that time, or none is pending. */
  std::optional<HttpTransferResult> Next(std::chrono::milliseconds wait);

private:
  struct State;
  std::unique_ptr<State> state_;
};

} // namespace pp::core
