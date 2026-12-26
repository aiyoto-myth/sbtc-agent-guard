;; ============================================================================
;; sbtc-agent-vault.clar (Clarity 3 / Stacks Epoch 3.0 Nakamoto)
;; ============================================================================
;; Owner-custodied sBTC Payment Escrow Vault for Autonomous AI Agents.
;;
;; Security & Invariant Guarantees:
;; 1. Owner-custodied funds: Each owner maintains an isolated sBTC balance.
;;    Owners can ALWAYS withdraw their own balance, even during a global
;;    emergency pause.
;; 2. Direct-caller & contract-caller authorization: Prevents tx-sender
;;    phishing via intermediary contracts by asserting (is-eq tx-sender contract-caller)
;;    and authorizing strictly against contract-caller.
;; 3. Pinned sBTC SIP-010 token contract: Prevents fake trait spoofing by
;;    checking (contract-of token) against the pinned sBTC contract principal.
;;    Defaults to mainnet 'SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token
;;    and can only be re-pointed by admin when total deposits == u0 (for testnet).
;; 4. Bounded spend caps & rolling block-window budgets: Enforces per-tx cap
;;    and rolling stacks-block-height window cap with explicit underflow and
;;    overflow guards before every arithmetic operation.
;; 5. Merchant allowlist: Agents may only settle sBTC to merchants explicitly
;;    allowlisted by the vault owner.
;; 6. Replay-nonce tracking: Every agent spend requires a unique owner-scoped
;;    nonce recorded on-chain to prevent duplicate execution / replay.
;; 7. Checks-Effects-Interactions & checked try! transfers: State updates
;;    precede external SIP-010 calls, and all transfer responses are propagated
;;    via try!.
;; ============================================================================

(use-trait sip-010-trait .sip-010-trait.sip-010-trait)

;; ----------------------------------------------------------------------------
;; Constants
;; ----------------------------------------------------------------------------
(define-constant CONTRACT-OWNER tx-sender)
(define-constant MAX-UINT u340282366920938463463374607431768211455)

;; Error codes
(define-constant ERR-UNAUTHORIZED (err u100))
(define-constant ERR-CONTRACT-CALL-DISALLOWED (err u101))
(define-constant ERR-PAUSED (err u102))
(define-constant ERR-VAULT-PAUSED (err u103))
(define-constant ERR-VAULT-NOT-FOUND (err u104))
(define-constant ERR-INVALID-PARAMS (err u105))
(define-constant ERR-ZERO-AMOUNT (err u106))
(define-constant ERR-INVALID-TOKEN (err u107))
(define-constant ERR-INSUFFICIENT-BALANCE (err u108))
(define-constant ERR-EXCEEDS-TX-CAP (err u109))
(define-constant ERR-WINDOW-BUDGET-EXCEEDED (err u110))
(define-constant ERR-MERCHANT-NOT-ALLOWLISTED (err u111))
(define-constant ERR-NONCE-REPLAY (err u112))
(define-constant ERR-OVERFLOW (err u113))
(define-constant ERR-TOKEN-LOCKED (err u114))

;; ----------------------------------------------------------------------------
;; Global Data Variables
;; ----------------------------------------------------------------------------

;; Global emergency circuit breaker (halts agent spends; never halts owner withdrawals)
(define-data-var emergency-paused bool false)

;; Pinned sBTC SIP-010 token contract (defaults to official mainnet sBTC)
(define-data-var sbtc-token-contract principal 'SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token)

;; Total sBTC held across all owner vaults (invariant: sum of all vault balances)
(define-data-var total-vault-deposits uint u0)

;; ----------------------------------------------------------------------------
;; Data Maps
;; ----------------------------------------------------------------------------

;; Per-owner vault configuration and rolling-window budget state
(define-map vaults
  { owner: principal }
  {
    agent: principal,
    balance: uint,
    max-per-tx: uint,
    window-cap: uint,
    window-blocks: uint,
    window-start: uint,
    window-spent: uint,
    paused: bool
  }
)

;; Per-owner allowlisted merchant principals
(define-map merchant-allowlist
  { owner: principal, merchant: principal }
  bool
)

;; Per-owner replay protection nonce registry
(define-map used-nonces
  { owner: principal, nonce: uint }
  {
    spent-at: uint,
    amount: uint,
    merchant: principal
  }
)

;; ----------------------------------------------------------------------------
;; Admin Functions
;; ----------------------------------------------------------------------------

;; Toggle global emergency pause on agent spends.
;; Owners retain unconditional withdrawal rights even while paused.
(define-public (set-emergency-pause (paused bool))
  (begin
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (is-eq contract-caller CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (var-set emergency-paused paused)
    (print {
      event: "emergency-pause-updated",
      paused: paused,
      caller: contract-caller,
      block: stacks-block-height
    })
    (ok paused)
  )
)

;; Configure pinned sBTC token principal (e.g., testnet/simnet deployment).
;; Locked once any funds are deposited to prevent post-deposit token swapping.
(define-public (set-sbtc-token (new-token principal))
  (begin
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (is-eq contract-caller CONTRACT-OWNER) ERR-UNAUTHORIZED)
    (asserts! (is-eq (var-get total-vault-deposits) u0) ERR-TOKEN-LOCKED)
    (var-set sbtc-token-contract new-token)
    (print {
      event: "sbtc-token-updated",
      token: new-token,
      block: stacks-block-height
    })
    (ok new-token)
  )
)

;; ----------------------------------------------------------------------------
;; Owner Vault Management Functions
;; ----------------------------------------------------------------------------

;; Create or update the caller's own agent vault policy.
;; Preserves existing balance and current rolling window usage if already created.
(define-public (configure-vault
    (agent principal)
    (max-per-tx uint)
    (window-cap uint)
    (window-blocks uint))
  (let (
    (owner contract-caller)
    (existing (map-get? vaults { owner: owner }))
  )
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (> max-per-tx u0) ERR-INVALID-PARAMS)
    (asserts! (>= window-cap max-per-tx) ERR-INVALID-PARAMS)
    (asserts! (> window-blocks u0) ERR-INVALID-PARAMS)
    (asserts! (not (is-eq agent owner)) ERR-INVALID-PARAMS)
    (match existing
      prev
        (map-set vaults
          { owner: owner }
          {
            agent: agent,
            balance: (get balance prev),
            max-per-tx: max-per-tx,
            window-cap: window-cap,
            window-blocks: window-blocks,
            window-start: (get window-start prev),
            window-spent: (get window-spent prev),
            paused: (get paused prev)
          }
        )
      (map-set vaults
        { owner: owner }
        {
          agent: agent,
          balance: u0,
          max-per-tx: max-per-tx,
          window-cap: window-cap,
          window-blocks: window-blocks,
          window-start: stacks-block-height,
          window-spent: u0,
          paused: false
        }
      )
    )
    (print {
      event: "vault-configured",
      owner: owner,
      agent: agent,
      max-per-tx: max-per-tx,
      window-cap: window-cap,
      window-blocks: window-blocks,
      block: stacks-block-height
    })
    (ok true)
  )
)

;; Pause or unpause the caller's own vault independently of global pause.
(define-public (set-vault-paused (paused bool))
  (let (
    (owner contract-caller)
    (vault (unwrap! (map-get? vaults { owner: owner }) ERR-VAULT-NOT-FOUND))
  )
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (map-set vaults
      { owner: owner }
      (merge vault { paused: paused })
    )
    (print {
      event: "vault-pause-updated",
      owner: owner,
      paused: paused,
      block: stacks-block-height
    })
    (ok paused)
  )
)

;; Add or remove a merchant from the caller's vault allowlist.
(define-public (set-merchant-allowed (merchant principal) (allowed bool))
  (let (
    (owner contract-caller)
  )
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (is-some (map-get? vaults { owner: owner })) ERR-VAULT-NOT-FOUND)
    (if allowed
      (map-set merchant-allowlist { owner: owner, merchant: merchant } true)
      (map-delete merchant-allowlist { owner: owner, merchant: merchant })
    )
    (print {
      event: "merchant-allowlist-updated",
      owner: owner,
      merchant: merchant,
      allowed: allowed,
      block: stacks-block-height
    })
    (ok allowed)
  )
)

;; Deposit sBTC into the caller's own vault.
(define-public (deposit-sbtc (token <sip-010-trait>) (amount uint))
  (let (
    (owner contract-caller)
    (vault (unwrap! (map-get? vaults { owner: owner }) ERR-VAULT-NOT-FOUND))
    (current-balance (get balance vault))
    (current-total (var-get total-vault-deposits))
    (vault-principal (as-contract tx-sender))
  )
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (not (var-get emergency-paused)) ERR-PAUSED)
    (asserts! (is-eq (contract-of token) (var-get sbtc-token-contract)) ERR-INVALID-TOKEN)
    (asserts! (> amount u0) ERR-ZERO-AMOUNT)
    (asserts! (<= amount (- MAX-UINT current-balance)) ERR-OVERFLOW)
    (asserts! (<= amount (- MAX-UINT current-total)) ERR-OVERFLOW)
    ;; Update state before external token transfer (Checks-Effects-Interactions)
    (map-set vaults
      { owner: owner }
      (merge vault { balance: (+ current-balance amount) })
    )
    (var-set total-vault-deposits (+ current-total amount))
    ;; Pull sBTC from owner into vault contract; propagate any error via try!
    (try! (contract-call? token transfer amount owner vault-principal none))
    (print {
      event: "sbtc-deposited",
      owner: owner,
      amount: amount,
      new-balance: (+ current-balance amount),
      block: stacks-block-height
    })
    (ok (+ current-balance amount))
  )
)

;; Owner escape-hatch withdrawal: always allowed, even when paused.
(define-public (withdraw-sbtc (token <sip-010-trait>) (amount uint))
  (let (
    (owner contract-caller)
    (vault (unwrap! (map-get? vaults { owner: owner }) ERR-VAULT-NOT-FOUND))
    (current-balance (get balance vault))
    (current-total (var-get total-vault-deposits))
  )
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (is-eq (contract-of token) (var-get sbtc-token-contract)) ERR-INVALID-TOKEN)
    (asserts! (> amount u0) ERR-ZERO-AMOUNT)
    (asserts! (<= amount current-balance) ERR-INSUFFICIENT-BALANCE)
    (asserts! (<= amount current-total) ERR-INSUFFICIENT-BALANCE)
    ;; Update balances prior to outbound transfer
    (map-set vaults
      { owner: owner }
      (merge vault { balance: (- current-balance amount) })
    )
    (var-set total-vault-deposits (- current-total amount))
    ;; Transfer exact bounded amount from vault contract back to owner
    (try! (as-contract (contract-call? token transfer amount tx-sender owner none)))
    (print {
      event: "sbtc-withdrawn",
      owner: owner,
      amount: amount,
      remaining-balance: (- current-balance amount),
      block: stacks-block-height
    })
    (ok (- current-balance amount))
  )
)

;; ----------------------------------------------------------------------------
;; Agent Payment Execution
;; ----------------------------------------------------------------------------

;; Execute a policy-checked sBTC payment from an owner's vault to an allowlisted
;; merchant with per-tx cap, rolling block-window budget, and replay-nonce guard.
(define-public (agent-spend
    (token <sip-010-trait>)
    (owner principal)
    (merchant principal)
    (amount uint)
    (nonce uint)
    (memo (optional (buff 34))))
  (let (
    (vault (unwrap! (map-get? vaults { owner: owner }) ERR-VAULT-NOT-FOUND))
    (current-balance (get balance vault))
    (current-total (var-get total-vault-deposits))
    (window-start (get window-start vault))
    (window-blocks (get window-blocks vault))
    (window-cap (get window-cap vault))
    (elapsed (if (>= stacks-block-height window-start)
               (- stacks-block-height window-start)
               u0))
    (window-expired (>= elapsed window-blocks))
    (effective-start (if window-expired stacks-block-height window-start))
    (effective-spent (if window-expired u0 (get window-spent vault)))
  )
    ;; 1. Global & per-vault pause checks
    (asserts! (not (var-get emergency-paused)) ERR-PAUSED)
    (asserts! (not (get paused vault)) ERR-VAULT-PAUSED)

    ;; 2. Direct caller & authorized agent check (blocks tx-sender phishing)
    (asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)
    (asserts! (is-eq contract-caller (get agent vault)) ERR-UNAUTHORIZED)

    ;; 3. Pinned sBTC token contract check (blocks fake SIP-010 trait spoofing)
    (asserts! (is-eq (contract-of token) (var-get sbtc-token-contract)) ERR-INVALID-TOKEN)

    ;; 4. Spend bounds & balance underflow guards
    (asserts! (> amount u0) ERR-ZERO-AMOUNT)
    (asserts! (<= amount (get max-per-tx vault)) ERR-EXCEEDS-TX-CAP)
    (asserts! (<= amount current-balance) ERR-INSUFFICIENT-BALANCE)
    (asserts! (<= amount current-total) ERR-INSUFFICIENT-BALANCE)

    ;; 5. Rolling block-window budget guard (overflow-safe)
    (asserts! (>= window-cap effective-spent) ERR-WINDOW-BUDGET-EXCEEDED)
    (asserts! (<= amount (- window-cap effective-spent)) ERR-WINDOW-BUDGET-EXCEEDED)

    ;; 6. Merchant allowlist check
    (asserts!
      (default-to false (map-get? merchant-allowlist { owner: owner, merchant: merchant }))
      ERR-MERCHANT-NOT-ALLOWLISTED
    )

    ;; 7. Replay-nonce protection
    (asserts! (is-none (map-get? used-nonces { owner: owner, nonce: nonce })) ERR-NONCE-REPLAY)

    ;; 8. Effects before interaction
    (map-set used-nonces
      { owner: owner, nonce: nonce }
      {
        spent-at: stacks-block-height,
        amount: amount,
        merchant: merchant
      }
    )
    (map-set vaults
      { owner: owner }
      (merge vault {
        balance: (- current-balance amount),
        window-start: effective-start,
        window-spent: (+ effective-spent amount)
      })
    )
    (var-set total-vault-deposits (- current-total amount))

    ;; 9. Outbound sBTC settlement to allowlisted merchant (try!-checked)
    (try! (as-contract (contract-call? token transfer amount tx-sender merchant memo)))

    (print {
      event: "agent-spend",
      owner: owner,
      agent: contract-caller,
      merchant: merchant,
      amount: amount,
      nonce: nonce,
      window-spent: (+ effective-spent amount),
      block: stacks-block-height
    })
    (ok true)
  )
)

;; ----------------------------------------------------------------------------
;; Read-Only Views
;; ----------------------------------------------------------------------------

(define-read-only (get-vault (owner principal))
  (map-get? vaults { owner: owner })
)

(define-read-only (is-merchant-allowed (owner principal) (merchant principal))
  (default-to false (map-get? merchant-allowlist { owner: owner, merchant: merchant }))
)

(define-read-only (is-nonce-used (owner principal) (nonce uint))
  (is-some (map-get? used-nonces { owner: owner, nonce: nonce }))
)

(define-read-only (get-nonce-record (owner principal) (nonce uint))
  (map-get? used-nonces { owner: owner, nonce: nonce })
)

(define-read-only (get-remaining-window-budget (owner principal))
  (match (map-get? vaults { owner: owner })
    vault
      (let (
        (window-start (get window-start vault))
        (window-blocks (get window-blocks vault))
        (window-cap (get window-cap vault))
        (elapsed (if (>= stacks-block-height window-start)
                   (- stacks-block-height window-start)
                   u0))
        (effective-spent (if (>= elapsed window-blocks) u0 (get window-spent vault)))
      )
        (if (>= window-cap effective-spent)
          (ok (- window-cap effective-spent))
          (ok u0)
        )
      )
    ERR-VAULT-NOT-FOUND
  )
)

(define-read-only (is-paused)
  (var-get emergency-paused)
)

(define-read-only (get-sbtc-token)
  (var-get sbtc-token-contract)
)

(define-read-only (get-total-deposits)
  (var-get total-vault-deposits)
)
