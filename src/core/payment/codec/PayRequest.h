#pragma once

#include "common/Value.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pp::core {

/**
 * The payment request an app hands to a wallet (pp-specs contracts/relay/PAYMENT.md § The payment request): what one
 * ledger transfer must be to pay a relay's quote. As text, for a QR code or a paste:
 *
 *   pp-pay-v1:<base64url, unpadded, of the JSON {network, pay_to, amount, reference, expires_at}>
 *
 * The amounts and the account number are canonical decimal strings of u64 (the ledger's amounts are u64). Unknown keys
 * are ignored. In pp_core_payment_codec, which links pp-cpp-common alone: a wallet takes it without the rest of
 * pp-cpp-core.
 */
inline constexpr std::string_view kPayRequestPrefix = "pp-pay-v1:";
/** A network id is 1 to 256 bytes with no control character, as a provider id. */
inline constexpr size_t kMaxPayNetworkIdBytes = 256;
/**
 * The request's JSON is at most 1536 bytes before base64url, the bound of a relay link and a card (PAYMENT.md § The
 * payment request, "Its length"): at most 2048 characters after the prefix.
 */
inline constexpr size_t kMaxPayRequestJsonBytes = 1536;
inline constexpr size_t kMaxPayRequestTextChars = 2048;

struct PayRequest {
  /** The ledger's `networkId`. */
  std::string network;
  /** The provider's ledger account number. */
  uint64_t pay_to = 0;
  /** What to send, in the native token's smallest unit: above 0. The ledger's fee is paid on top. */
  uint64_t amount = 0;
  /** The transfer's whole `meta` (core/payment/codec/PayReference.h). */
  std::string reference;
  /** Unix ms: the transfer's validity must end by then (PayTransferValidUntilS). */
  int64_t expires_at = 0;

  bool operator==(const PayRequest&) const = default;
};

/** `{network, pay_to, amount, reference, expires_at}`, the numbers but `expires_at` as decimal strings. */
pp::common::Object PayRequestToJson(const PayRequest& request);
/**
 * `pp-pay-v1:` and the unpadded base64url of the compact JSON. Empty means no request can be written: the JSON is over
 * kMaxPayRequestJsonBytes, and a writer never writes a longer one (PAYMENT.md § The payment request). A caller shows a
 * person no request (no QR code, no link) for an empty text. A request a reader takes, or PayRequestForQuote makes,
 * always fits.
 */
std::string PayRequestText(const PayRequest& request);

enum class PayRequestVerdict : uint8_t {
  kAccepted,
  /** Not a payment request this app reads: the prefix, the base64url, the JSON or a field. */
  kMalformed,
  /** A well-formed request on a network the wallet holds no pinned card for: it is not paid. */
  kNetworkNotHeld,
};

struct PayRequestRead {
  PayRequestVerdict verdict = PayRequestVerdict::kMalformed;
  /** kAccepted: the request. */
  PayRequest request;
  /** Why it was refused, for a log line. */
  std::string reason;

  bool accepted() const { return verdict == PayRequestVerdict::kAccepted; }
};

/**
 * A wallet reads a request: ASCII spaces and line ends around the text are dropped (a paste), then the prefix, at most
 * kMaxPayRequestTextChars after it (a longer one is refused before it is decoded, PAYMENT.md § The payment request),
 * the canonical unpadded base64url, a JSON object, and its five fields (`network` 1 to 256 bytes with no control
 * character; `pay_to` and `amount` canonical decimal u64 strings, `amount` above 0; `reference` a reference as a relay
 * writes it; `expires_at` a JSON integer above 0). Then the network: one not in `held_networks` (the networkIds of the
 * wallet's pinned network cards) is kNetworkNotHeld, as the string alone does not prove a network.
 *
 * Whether `expires_at` has passed is the caller's to judge against its clock.
 */
PayRequestRead ReadPayRequest(std::string_view text, const std::vector<std::string>& held_networks);

/**
 * When the transfer's validity window ends, in the ledger's seconds: `min(floor(expires_at / 1000), window_start_s +
 * max_window_s)`, so the ledger refuses a payment made too late (PAYMENT.md § The payment request).
 */
int64_t PayTransferValidUntilS(const PayRequest& request, int64_t window_start_s, int64_t max_window_s);

/**
 * A canonical decimal u64: digits only, no sign, no leading zero but "0" itself, at most 2^64 − 1. What the quote's and
 * the request's amounts and account numbers are written as.
 */
std::optional<uint64_t> ReadPayDecimal(std::string_view text);
std::string PayDecimal(uint64_t value);

/** 1 to 256 bytes with no control character (no byte below 0x20, nor 0x7F). */
bool IsPayNetworkId(std::string_view network);

} // namespace pp::core
