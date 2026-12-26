;; Buggy Fixture 04: Unguarded Arithmetic Underflow (CLR-004)
;; Vulnerable: subtracts user-supplied `amount` from `current` without first
;; asserting (>= current amount) or (<= amount current), causing runtime abort.

(define-constant ERR-CALLER (err u101))
(define-constant ERR-ZERO (err u102))

(define-map credits { user: principal } uint)

(define-public (deduct-credit (amount uint))
  (let (
    (user contract-caller)
    (current (default-to u0 (map-get? credits { user: user })))
  )
    (asserts! (is-eq tx-sender contract-caller) ERR-CALLER)
    (asserts! (> amount u0) ERR-ZERO)
    ;; BUG: no (>= current amount) guard before subtracting uints
    (map-set credits { user: user } (- current amount))
    (ok true)
  )
)
