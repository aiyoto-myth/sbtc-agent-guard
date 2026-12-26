# sBTC Agent Guard (`sbtc_agent_guard`) v0.1 PoC

**Owner-Custodied Clarity 3 sBTC Agent Payment Escrow & Zero-Dependency Clarity Static Safety Analyzer** built for the Stacks Nakamoto / sBTC ecosystem.

## Overview

Autonomous AI agents increasingly pay for APIs, compute, data feeds, and merchant services—yet handing an agent a raw private key with unrestricted sBTC access is unsafe. At the same time, Clarity smart contract builders need fast, zero-dependency static invariant checking in CI before deploying Bitcoin-backed vaults.

`sbtc_agent_guard` pairs two composable open-source building blocks:

1. **Clarity 3 sBTC Agent Escrow Vault ([contracts/sbtc-agent-vault.clar](contracts/sbtc-agent-vault.clar))**
   - **Owner-custodied sBTC vaults**: Per-owner isolated balances; owners retain unconditional escape-hatch withdrawals (`withdraw-sbtc`) even during a global emergency pause.
   - **Pinned SIP-010 sBTC token**: Defaults to official Stacks mainnet sBTC (`SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token`); configurable for testnet/simnet only when `total-vault-deposits == u0` (immutable once funds exist).
   - **Per-tx spend caps & rolling `stacks-block-height` window budgets**: Prevents runaway agent spending across Nakamoto blocks with explicit overflow/underflow guards.
   - **Merchant allowlist**: Agents can only transfer sBTC to merchants explicitly approved by the vault owner.
   - **Replay-nonce registry**: Owner-scoped unique nonces prevent duplicate/replayed payment execution.
   - **Direct-caller & `contract-caller` auth**: Asserts `(is-eq tx-sender contract-caller)` on every mutating entrypoint to neutralize intermediary contract phishing.

2. **Zero-Dependency Clarity Static Invariant & Safety Linter CLI ([clarity_audit_cli.py](clarity_audit_cli.py))**
   - Full pure-Python S-expression lexer & AST parser with line/column spans (zero external pip dependencies).
   - Supports `text`, `json`, and **SARIF 2.1.0** (GitHub Code Scanning) output formats.
   - Built-in rule suite:
     - `CLR-001` (`high`): `tx-sender` authorization phishing without `contract-caller` / direct-caller check
     - `CLR-002` (`critical`): Unchecked `stx-transfer?` / `stx-transfer-memo?` return value
     - `CLR-003` (`critical`): Unchecked `ft-transfer?` / SIP-010 `transfer` return value
     - `CLR-004` (`high`): Unguarded `uint` subtraction underflow or addition/multiplication overflow
     - `CLR-005` (`high`): Unsafe `as-contract` transfer (unbounded amount, unpinned SIP-010 trait, or missing caller/recipient guard)
     - `CLR-006` (`critical`): Missing access control on state-mutating `define-public` function
     - `CLR-007` (`medium`): Deprecated Clarity 2 `block-height` keyword in Clarity 3 contracts

## Quick Start & Verification

```bash
# 1. Audit our clean Clarity 3 contracts (expects 0 findings, exit code 0)
python3 clarity_audit_cli.py contracts/

# 2. Audit the 6 intentionally buggy Clarity fixtures (expects 6/6 caught, exit code 1)
python3 clarity_audit_cli.py tests/fixtures/

# 3. Export SARIF 2.1.0 report for GitHub Code Scanning
python3 clarity_audit_cli.py contracts/ --format sarif

# 4. Run full unit & integration test suite
python3 -m unittest discover -s tests -v
```
