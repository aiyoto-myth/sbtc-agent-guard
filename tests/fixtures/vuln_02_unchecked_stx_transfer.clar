;; Buggy Fixture 02: Unchecked stx-transfer? Return Value (CLR-002)
;; Vulnerable: calls stx-transfer? inside begin without try!/unwrap!, allowing
;; an attacker with 0 STX to mark their invoice as paid on-chain.

(define-constant ERR-CALLER (err u101))
(define-constant ERR-ZERO (err u102))

(define-map paid-invoices { payer: principal, invoice-id: uint } bool)

(define-public (pay-invoice (recipient principal) (invoice-id uint) (amount uint))
  (begin
    (asserts! (is-eq tx-sender contract-caller) ERR-CALLER)
    (asserts! (> amount u0) ERR-ZERO)
    ;; BUG: stx-transfer? response is silently discarded!
    (stx-transfer? amount contract-caller recipient)
    (map-set paid-invoices { payer: contract-caller, invoice-id: invoice-id } true)
    (ok true)
  )
)
