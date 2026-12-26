;; Buggy Fixture 01: tx-sender Authorization Phishing (CLR-001)
;; Vulnerable: authenticates admin solely via `tx-sender`, allowing a malicious
;; intermediary contract called by ADMIN to hijack the treasury address.

(define-constant ADMIN tx-sender)
(define-constant ERR-UNAUTH (err u401))

(define-data-var treasury principal tx-sender)

(define-public (set-treasury (new-treasury principal))
  (begin
    ;; BUG: uses tx-sender without checking contract-caller or direct-caller invariant
    (asserts! (is-eq tx-sender ADMIN) ERR-UNAUTH)
    (var-set treasury new-treasury)
    (ok new-treasury)
  )
)
