# payment — capability docs

Payment promises: the signed promise a payer gives before a service and releases after it, its codec and the checks a
receiver runs, the store and the lifecycle, the counterparties to avoid; and the unit amounts are in (`pp_credit`,
node-services NS009). Every paid service uses them (Hongwei, 2026-12-05: almost all services will deal with payment),
so they sit low, over people. What a service charges (an app's initiation pricing for contacting someone, a provider's
offer) and how a promise travels (the app's control lane) stay with the service.

**Paths:** [`payment/`](../src/core/payment/), included as `"core/payment/…"`. Its targets are in
[`CMakeLists.txt`](../src/core/payment/CMakeLists.txt); its tests carry the CTest label `capability:payment`.

**Targets:** `pp_core_payment`; `pp_core_payment_codec` ([`payment/codec/`](../src/core/payment/codec/)), paying a relay's
quote as a wallet does (pp-specs [PAYMENT.md](https://github.com/people-post/pp-specs/blob/main/contracts/relay/PAYMENT.md)):
the `pp-pay/1:` reference (`PayReference.h`) and the `pp-pay-v1:` payment request (`PayRequest.h`: read only with the
wallet's held networks, the decimal amounts, the transfer's validity end). It links pp-cpp-common alone, checked at
configure (`pp_assert_links_only`, `cmake/PpLinkClosure.cmake`) and by its tests linking it alone; its base64url is its
own (`internal/`). A build without the rest of core adds it through `cmake/PpCorePaymentCodec.cmake`, as CI does in
`cmake/consumers/payment-codec`. The relay's side (the offer's `pay_to`, the quote) is net's (`RelayPayment.h`).

**Below it:** people (the signer, the counterparty's trust) and the base.

**Not yet:** settlement. `PaymentRailsAvailable()` is false, so any positive amount is unpayable; a promise names no
issuer, which NS009 asks for before real payments ship (a signed-format change, version 2 of the promise).

## Docs about it

- Decisions: pp-specs node-services [NS009](https://github.com/people-post/pp-specs/blob/main/programs/node-services/DECISIONS.md#ns009--credits-price-and-hold-balances-the-ledger-token-settles)
