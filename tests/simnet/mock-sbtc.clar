;; Test-only SIP-010 token standing in for sBTC on simnet/devnet.
;; Used by tests/simnet/smoke.sh. Never deploy to mainnet.
(impl-trait .sip-010-trait.sip-010-trait)

(define-fungible-token sbtc-token)

(define-constant ERR_NOT_TOKEN_OWNER (err u4))

(define-public (transfer (amount uint) (sender principal) (recipient principal) (memo (optional (buff 34))))
  (begin
    (asserts! (is-eq tx-sender sender) ERR_NOT_TOKEN_OWNER)
    (try! (ft-transfer? sbtc-token amount sender recipient))
    (match memo m (begin (print m) true) true)
    (ok true)
  )
)

;; Open faucet: test-only.
(define-public (faucet (amount uint))
  (ft-mint? sbtc-token amount tx-sender)
)

(define-read-only (get-name) (ok "Mock sBTC"))
(define-read-only (get-symbol) (ok "sBTC"))
(define-read-only (get-decimals) (ok u8))
(define-read-only (get-balance (who principal)) (ok (ft-get-balance sbtc-token who)))
(define-read-only (get-total-supply) (ok (ft-get-supply sbtc-token)))
(define-read-only (get-token-uri) (ok none))
