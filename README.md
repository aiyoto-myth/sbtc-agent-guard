# sBTC Agent Guard (`sbtc_agent_guard`) v0.1 PoC

**Owner-Custodied Clarity 7 sBTC Agent Payment Escrow & Zero-Dependency Clarity Static Safety Analyzer** built for the Stacks Nakamoto / sBTC ecosystem.

## Overview

Autonomous AI agents increasingly pay for APIs, compute, data feeds, and merchant services—yet handing an agent a raw private key with unrestricted sBTC access is unsafe. At the same time, Clarity smart contract builders need fast, zero-dependency static invariant checking in CI before deploying Bitcoin-backed vaults.

`sbtc_agent_guard` pairs two composable open-source building blocks:

1. **Clarity 7 sBTC Agent Escrow Vault ([contracts/sbtc-agent-vault.clar](contracts/sbtc-agent-vault.clar))**
   - **Owner-custodied sBTC vaults**: Per-owner isolated balances; owners retain unconditional escape-hatch withdrawals (`withdraw-sbtc`) even during a global emergency pause.
   - **Pinned SIP-010 sBTC token**: Defaults to official Stacks mainnet sBTC (`SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token`); configurable for testnet/simnet only when `total-vault-deposits == u0` (immutable once funds exist).
   - **Per-tx spend caps & rolling `stacks-block-height` window budgets**: Prevents runaway agent spending across Nakamoto blocks with explicit overflow/underflow guards.
   - **Merchant allowlist**: Agents can only transfer sBTC to merchants explicitly approved by the vault owner.
   - **Replay-nonce registry**: Owner-scoped unique nonces prevent duplicate/replayed payment execution.
   - **Direct-caller & `contract-caller` auth**: Asserts `(is-eq tx-sender contract-caller)` on every mutating entrypoint to neutralize intermediary contract phishing.
   - **Clarity 4+ asset allowances**: every outbound transfer runs inside `as-contract?` with a `with-ft` allowance capped at exactly the checked `amount` of the pinned token.
   - **Compiler-checked**: `clarinet check` (Clarinet 4.3.0, Clarity 7, latest epoch) passes with 0 errors and 0 lint warnings, and a simnet smoke test executes the real contract in CI.

2. **Zero-Dependency Clarity Static Invariant & Safety Linter CLI ([clarity_audit_cli.py](clarity_audit_cli.py))**
   - Full pure-Python S-expression lexer & AST parser with line/column spans (zero external pip dependencies).
   - Supports `text`, `json`, and **SARIF 2.1.0** (GitHub Code Scanning) output formats.
   - Built-in rule suite:
     - `CLR-001` (`high`): `tx-sender` authorization phishing without `contract-caller` / direct-caller check
     - `CLR-002` (`critical`): Unchecked `stx-transfer?` / `stx-transfer-memo?` return value
     - `CLR-003` (`critical`): Unchecked `ft-transfer?` / SIP-010 `transfer` return value
     - `CLR-004` (`high`): Unguarded `uint` subtraction underflow or addition/multiplication overflow
     - `CLR-005` (`high`): Unsafe `as-contract` / `as-contract?` transfer (unbounded amount, unpinned SIP-010 trait, or missing caller/recipient guard)
     - `CLR-006` (`critical`): Missing access control on state-mutating `define-public` function
     - `CLR-007` (`medium`): Deprecated Clarity 2 `block-height` keyword in Clarity 3+ contracts

## Quick Start & Verification

```bash
# 1. Audit our clean Clarity contracts (expects 0 findings, exit code 0)
python3 clarity_audit_cli.py contracts/

# 2. Audit the 6 intentionally buggy Clarity fixtures (expects 6/6 caught, exit code 1)
python3 clarity_audit_cli.py tests/fixtures/

# 3. Export SARIF 2.1.0 report for GitHub Code Scanning
python3 clarity_audit_cli.py contracts/ --format sarif

# 4. Run full unit & integration test suite
python3 -m unittest discover -s tests -v

# 5. Compile + type-check + lint the real Clarity source (needs the clarinet binary)
clarinet check

# 6. Execute the real contract on simnet: deposit, agent spend, cap / window budget /
#    allowlist / replay-nonce / pause rejections, owner withdrawal (25 checked steps)
tests/simnet/smoke.sh
```

Note: `tests/test_vault_state_invariants.py` is a Python reference model of the vault rules;
the on-chain behaviour itself is exercised by `clarinet check` and `tests/simnet/smoke.sh`.
`tests/simnet/mock-sbtc.clar` is a test-only SIP-010 stand-in for sBTC and must never be deployed to mainnet.
