;; SIP-010 Fungible Token Standard Trait (Clarity 3)
;; Mainnet canonical reference:
;;   'SP3FBR2AGK5H9QBDH3EEN6DF8EK8JY7RX8QJ5SVTE.sip-010-trait-ft-standard.sip-010-trait
;; Official Mainnet sBTC SIP-010 token:
;;   'SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token

(define-trait sip-010-trait
  (
    ;; Transfer tokens from sender to recipient with an optional 34-byte memo
    (transfer (uint principal principal (optional (buff 34))) (response bool uint))

    ;; Human-readable token name
    (get-name () (response (string-ascii 32) uint))

    ;; Ticker symbol
    (get-symbol () (response (string-ascii 32) uint))

    ;; Number of decimal places (sBTC uses u8)
    (get-decimals () (response uint uint))

    ;; Token balance for a given principal
    (get-balance (principal) (response uint uint))

    ;; Total circulating supply
    (get-total-supply () (response uint uint))

    ;; Optional metadata URI
    (get-token-uri () (response (optional (string-utf8 256)) uint))
  )
)
