#pragma once

#include "core/people/types/IAccountSigningAccess.h"
#include "core/people/types/IContactTrustAccess.h"
#include "core/payment/PaymentPromiseTypes.h"
#include "core/payment/PaymentPromiseInbound.h"
#include "core/payment/PaymentPromiseStore.h"
#include "common/Error.h"

#include <cstdint>
#include <string>
#include "core/types/CommonNames.h"

namespace pp::core {

/**
 * Local payment-promise lifecycle helpers.
 * Create / accept / outcome / avoid using the unlocked account ML-DSA key.
 * No wire protocol or settlement — durable signed receipts only.
 */
class PaymentPromiseLifecycle {
public:
  struct OfferParams {
    /** Counterparty Account ID (`account:…`). */
    std::string counterparty_account_id;
    /** When true, local account is payer; otherwise local is payee. */
    bool local_is_payer = true;
    int64_t amount_minor = 0;
    std::string service_ref;
    std::string terms_hash_b64;
    std::string content_commitment_b64;
    PaymentPromiseReleaseRule release_rule = PaymentPromiseReleaseRule::PayerAck;
    /** 0 = no expiry. Absolute unix ms. */
    int64_t expires_at_ms = 0;
  };

  /** Create Offered receipt, sign with local account key, upsert. */
  static Roe<PaymentPromise> CreateOffer(PaymentPromiseStore& store, IAccountSigningAccess& identity,
                                         const OfferParams& params);

  /** Move Offered → Accepted and attach local counterparty signature; refused once the promise's end has passed. */
  static Roe<PaymentPromise> Accept(PaymentPromiseStore& store, IAccountSigningAccess& identity,
                                    const std::string& promise_id);

  /** Non-terminal progress marker (Accepted → Delivering). No new signature. */
  static Roe<PaymentPromise> MarkDelivering(PaymentPromiseStore& store, const std::string& promise_id);

  /**
   * Record a terminal outcome (Released / Rejected / Expired / Disputed),
   * sign outcome bytes with local account key, upsert.
   */
  static Roe<PaymentPromise> RecordOutcome(PaymentPromiseStore& store, IAccountSigningAccess& identity,
                                           const std::string& promise_id, PaymentPromiseState outcome,
                                           const std::string& note = {});

  /**
   * Commit a staged receipt from the counterparty (the user's accept). Its signature and
   * transition are checked again against our current copy (MergeInboundPaymentPromise). An accept of our offer is
   * refused once the promise's end has passed (by this device's clock).
   */
  static Roe<PaymentPromise> CommitInbound(PaymentPromiseStore& store, IAccountSigningAccess& identity,
                                           const AccountSigningKeyLookup& account_key, const std::string& promise_id);

  /** Stamp local_avoid + best-effort contact Blocked for counterparty. */
  static Roe<void> AvoidCounterparty(PaymentPromiseStore& store, IContactTrustAccess& contacts,
                                     IAccountSigningAccess& identity, const std::string& promise_id);
};

} // namespace pp::core
