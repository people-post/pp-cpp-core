#pragma once

#include <cstdint>

namespace pp::core {

/**
 * The unit amounts are in (node-services NS009: one unit, `pp_credit`, 1:1 with the ledger token; the issuer is named on
 * the payment, not in the unit).
 */
inline constexpr const char* kPaymentCurrencyId = "pp_credit";

/** True when an amount is free: the protocol branches on this, never on a mode label. */
inline constexpr bool IsFreeAmount(const int64_t amount_minor) {
  return amount_minor <= 0;
}

/** An offer meets an advertised floor (a floor missing or 0 accepts any non-negative offer). */
inline constexpr bool OfferMeetsFloor(const int64_t offer_minor, const int64_t floor_minor) {
  if (offer_minor < 0) {
    return false;
  }
  return offer_minor >= floor_minor;
}

/** No settlement is wired yet: any positive amount is unpayable. */
inline constexpr bool PaymentRailsAvailable() {
  return false;
}

inline constexpr bool CanPayAmount(const int64_t amount_minor) {
  return IsFreeAmount(amount_minor) || PaymentRailsAvailable();
}

} // namespace pp::core
