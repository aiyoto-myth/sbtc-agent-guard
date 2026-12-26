;; Buggy Fixture 03: Unchecked SIP-010 / FT Transfer Return Value (CLR-003)
;; Vulnerable: discards the (response bool uint) of SIP-010 transfer, letting
;; an attacker record a settled sBTC payment without actually transferring sBTC.

(use-trait sip-010-trait .sip-010-trait.sip-010-trait)

(define-constant ERR-CALLER (err u101))
(define-constant ERR-ZERO (err u102))

(define-map receipts { payer: principal, order-id: uint } uint)

(define-public (record-sbtc-payment
    (token <sip-010-trait>)
    (merchant principal)
    (order-id uint)
    (amount uint))
  (begin
    (asserts! (is-eq tx-sender contract-caller) ERR-CALLER)
    (asserts! (> amount u0) ERR-ZERO)
    ;; BUG: SIP-010 transfer response is ignored instead of wrapped in try!
    (contract-call? token transfer amount contract-caller merchant none)
    (map-set receipts { payer: contract-caller, order-id: order-id } amount)
    (ok true)
  )
)
