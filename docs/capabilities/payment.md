# payment — capability docs

Payment promises: the signed promise a payer gives before a service and releases after it, its codec and the checks a
receiver runs, the store and the lifecycle, the counterparties to avoid; and the unit amounts are in (`pp_credit`,
node-services NS009). Every paid service uses them (Hongwei, 2026-12-05: almost all services will deal with payment),
so they sit low, over people. What a service charges (pp-dude's initiation pricing for contacting someone, a provider's
offer) and how a promise travels (pp-dude's control lane) stay with the service.

**Paths:** [`payment/`](../../src/core/payment/), included as `"core/payment/…"`. Its targets are in
[`CMakeLists.txt`](../../src/core/payment/CMakeLists.txt); its tests carry the CTest label `capability:payment`.

**Targets:** `pp_core_payment`.

**Below it:** people (the signer, the counterparty's trust) and the base.

**Not yet:** settlement. `PaymentRailsAvailable()` is false, so any positive amount is unpayable; a promise names no
issuer, which NS009 asks for before real payments ship (a signed-format change, version 2 of the promise).

## Docs about it

- Projects: pp-dude [pricing](https://github.com/people-post/pp-dude/tree/main/projects/pricing) (P001, P002), where
  the promise was designed
- Decisions: pp-specs node-services [NS009](https://github.com/people-post/pp-specs/blob/main/programs/node-services/DECISIONS.md#ns009--credits-price-and-hold-balances-the-ledger-token-settles)
