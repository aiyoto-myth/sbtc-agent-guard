;; Buggy Fixture 05: Unsafe as-contract Transfer / Post-Condition Safety (CLR-005)
;; Vulnerable: executes an as-contract SIP-010 transfer with an unpinned trait
;; parameter (missing contract-of check) and an unbounded amount.

(use-trait sip-010-trait .sip-010-trait.sip-010-trait)

(define-constant AGENT tx-sender)
(define-constant ERR-CALLER (err u101))
(define-constant ERR-UNAUTH (err u401))

(define-public (agent-payout
    (token <sip-010-trait>)
    (recipient principal)
    (amount uint))
  (begin
    (asserts! (is-eq tx-sender contract-caller) ERR-CALLER)
    (asserts! (is-eq contract-caller AGENT) ERR-UNAUTH)
    ;; BUG: token trait is not pinned via (contract-of token) and amount has no cap/balance bound
    (try! (as-contract (contract-call? token transfer amount tx-sender recipient none)))
    (ok true)
  )
)
