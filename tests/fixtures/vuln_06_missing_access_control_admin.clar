;; Buggy Fixture 06: Missing Access Control on Public State Mutation (CLR-006)
;; Vulnerable: allows any arbitrary caller to overwrite global protocol fee state.

(define-constant ERR-FEE-TOO-HIGH (err u301))

(define-data-var protocol-fee-bps uint u25)

(define-public (set-protocol-fee (new-fee uint))
  (begin
    (asserts! (<= new-fee u500) ERR-FEE-TOO-HIGH)
    ;; BUG: mutates global state with zero contract-caller / tx-sender authorization!
    (var-set protocol-fee-bps new-fee)
    (ok new-fee)
  )
)
