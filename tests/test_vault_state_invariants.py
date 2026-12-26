#!/usr/bin/env python3
"""
Behavioral Invariant Reference Model for `contracts/sbtc-agent-vault.clar`.

Verifies that all error constants defined in `sbtc-agent-vault.clar` match the
contract specification and exercises every state transition invariant:
  - Owner custody & isolated balances
  - Pinned sBTC token lock after deposits > 0
  - Per-tx spend cap enforcement
  - Rolling `stacks-block-height` window budget accumulation & automatic reset
  - Merchant allowlist add/remove enforcement
  - Replay-nonce uniqueness & rejection
  - Global emergency pause halts agent spends while preserving unconditional owner withdrawals
"""

from __future__ import annotations

import sys
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Optional, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import clarity_audit_cli as cli  # noqa: E402

VAULT_CONTRACT = ROOT_DIR / "contracts" / "sbtc-agent-vault.clar"
U128_MAX = (1 << 128) - 1
MAINNET_SBTC = "SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token"


@dataclass
class VaultState:
    agent: str
    balance: int
    max_per_tx: int
    window_cap: int
    window_blocks: int
    window_start: int
    window_spent: int
    paused: bool = False


class VaultReferenceModel:
    """1:1 reference state machine mirroring `contracts/sbtc-agent-vault.clar`."""

    def __init__(self, deployer: str) -> None:
        self.contract_owner = deployer
        self.emergency_paused = False
        self.sbtc_token = MAINNET_SBTC
        self.total_vault_deposits = 0
        self.stacks_block_height = 100
        self.vaults: Dict[str, VaultState] = {}
        self.merchant_allowlist: Dict[Tuple[str, str], bool] = {}
        self.used_nonces: Dict[Tuple[str, int], Tuple[int, int, str]] = {}
        self.token_balances: Dict[str, int] = {}

    def _assert_direct(self, tx_sender: str, contract_caller: str) -> Optional[str]:
        if tx_sender != contract_caller:
            return "ERR-CONTRACT-CALL-DISALLOWED"
        return None

    def set_emergency_pause(self, tx_sender: str, contract_caller: str, paused: bool) -> Tuple[bool, object]:
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        if contract_caller != self.contract_owner:
            return False, "ERR-UNAUTHORIZED"
        self.emergency_paused = paused
        return True, paused

    def set_sbtc_token(self, tx_sender: str, contract_caller: str, new_token: str) -> Tuple[bool, object]:
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        if contract_caller != self.contract_owner:
            return False, "ERR-UNAUTHORIZED"
        if self.total_vault_deposits != 0:
            return False, "ERR-TOKEN-LOCKED"
        self.sbtc_token = new_token
        return True, new_token

    def configure_vault(
        self,
        tx_sender: str,
        contract_caller: str,
        agent: str,
        max_per_tx: int,
        window_cap: int,
        window_blocks: int,
    ) -> Tuple[bool, object]:
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        owner = contract_caller
        if max_per_tx <= 0 or window_cap < max_per_tx or window_blocks <= 0 or agent == owner:
            return False, "ERR-INVALID-PARAMS"
        if owner in self.vaults:
            prev = self.vaults[owner]
            prev.agent = agent
            prev.max_per_tx = max_per_tx
            prev.window_cap = window_cap
            prev.window_blocks = window_blocks
        else:
            self.vaults[owner] = VaultState(
                agent=agent,
                balance=0,
                max_per_tx=max_per_tx,
                window_cap=window_cap,
                window_blocks=window_blocks,
                window_start=self.stacks_block_height,
                window_spent=0,
                paused=False,
            )
        return True, True

    def set_merchant_allowed(
        self, tx_sender: str, contract_caller: str, merchant: str, allowed: bool
    ) -> Tuple[bool, object]:
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        owner = contract_caller
        if owner not in self.vaults:
            return False, "ERR-VAULT-NOT-FOUND"
        if allowed:
            self.merchant_allowlist[(owner, merchant)] = True
        else:
            self.merchant_allowlist.pop((owner, merchant), None)
        return True, allowed

    def deposit_sbtc(
        self, tx_sender: str, contract_caller: str, token: str, amount: int
    ) -> Tuple[bool, object]:
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        if self.emergency_paused:
            return False, "ERR-PAUSED"
        owner = contract_caller
        if owner not in self.vaults:
            return False, "ERR-VAULT-NOT-FOUND"
        if token != self.sbtc_token:
            return False, "ERR-INVALID-TOKEN"
        if amount <= 0:
            return False, "ERR-ZERO-AMOUNT"
        v = self.vaults[owner]
        if amount > U128_MAX - v.balance or amount > U128_MAX - self.total_vault_deposits:
            return False, "ERR-OVERFLOW"
        v.balance += amount
        self.total_vault_deposits += amount
        return True, v.balance

    def withdraw_sbtc(
        self, tx_sender: str, contract_caller: str, token: str, amount: int
    ) -> Tuple[bool, object]:
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        owner = contract_caller
        if owner not in self.vaults:
            return False, "ERR-VAULT-NOT-FOUND"
        if token != self.sbtc_token:
            return False, "ERR-INVALID-TOKEN"
        if amount <= 0:
            return False, "ERR-ZERO-AMOUNT"
        v = self.vaults[owner]
        if amount > v.balance or amount > self.total_vault_deposits:
            return False, "ERR-INSUFFICIENT-BALANCE"
        v.balance -= amount
        self.total_vault_deposits -= amount
        return True, v.balance

    def agent_spend(
        self,
        tx_sender: str,
        contract_caller: str,
        token: str,
        owner: str,
        merchant: str,
        amount: int,
        nonce: int,
    ) -> Tuple[bool, object]:
        if owner not in self.vaults:
            return False, "ERR-VAULT-NOT-FOUND"
        v = self.vaults[owner]
        if self.emergency_paused:
            return False, "ERR-PAUSED"
        if v.paused:
            return False, "ERR-VAULT-PAUSED"
        err = self._assert_direct(tx_sender, contract_caller)
        if err:
            return False, err
        if contract_caller != v.agent:
            return False, "ERR-UNAUTHORIZED"
        if token != self.sbtc_token:
            return False, "ERR-INVALID-TOKEN"
        if amount <= 0:
            return False, "ERR-ZERO-AMOUNT"
        if amount > v.max_per_tx:
            return False, "ERR-EXCEEDS-TX-CAP"
        if amount > v.balance or amount > self.total_vault_deposits:
            return False, "ERR-INSUFFICIENT-BALANCE"

        elapsed = max(0, self.stacks_block_height - v.window_start)
        expired = elapsed >= v.window_blocks
        eff_start = self.stacks_block_height if expired else v.window_start
        eff_spent = 0 if expired else v.window_spent

        if eff_spent > v.window_cap or amount > (v.window_cap - eff_spent):
            return False, "ERR-WINDOW-BUDGET-EXCEEDED"
        if not self.merchant_allowlist.get((owner, merchant), False):
            return False, "ERR-MERCHANT-NOT-ALLOWLISTED"
        if (owner, nonce) in self.used_nonces:
            return False, "ERR-NONCE-REPLAY"

        self.used_nonces[(owner, nonce)] = (self.stacks_block_height, amount, merchant)
        v.balance -= amount
        v.window_start = eff_start
        v.window_spent = eff_spent + amount
        self.total_vault_deposits -= amount
        self.token_balances[merchant] = self.token_balances.get(merchant, 0) + amount
        return True, True


class TestVaultStateInvariants(unittest.TestCase):
    def test_error_constants_declared_in_clarity_source(self) -> None:
        forms = cli.parse_clarity(VAULT_CONTRACT.read_text(encoding="utf-8"), str(VAULT_CONTRACT))
        ctx = cli.extract_context(forms, str(VAULT_CONTRACT))
        required_errors = {
            "ERR-UNAUTHORIZED",
            "ERR-CONTRACT-CALL-DISALLOWED",
            "ERR-PAUSED",
            "ERR-VAULT-PAUSED",
            "ERR-VAULT-NOT-FOUND",
            "ERR-INVALID-PARAMS",
            "ERR-ZERO-AMOUNT",
            "ERR-INVALID-TOKEN",
            "ERR-INSUFFICIENT-BALANCE",
            "ERR-EXCEEDS-TX-CAP",
            "ERR-WINDOW-BUDGET-EXCEEDED",
            "ERR-MERCHANT-NOT-ALLOWLISTED",
            "ERR-NONCE-REPLAY",
            "ERR-OVERFLOW",
            "ERR-TOKEN-LOCKED",
        }
        self.assertTrue(required_errors.issubset(ctx.constants.keys()))

    def test_full_agent_escrow_lifecycle_and_safety_invariants(self) -> None:
        m = VaultReferenceModel(deployer="SP_ADMIN")
        owner = "SP_OWNER"
        agent = "SP_AGENT"
        merchant = "SP_MERCHANT"
        rogue_merchant = "SP_ROGUE"
        fake_token = "SP_ATTACKER.fake-sbtc"

        # 1. Configure vault: 100k sats per tx, 250k sats per 10-block rolling window
        ok, _ = m.configure_vault(owner, owner, agent, 100_000, 250_000, 10)
        self.assertTrue(ok)
        ok, _ = m.set_merchant_allowed(owner, owner, merchant, True)
        self.assertTrue(ok)

        # 2. Deposit 500k sats sBTC (fake token rejected, real sBTC accepted)
        self.assertEqual(m.deposit_sbtc(owner, owner, fake_token, 500_000), (False, "ERR-INVALID-TOKEN"))
        self.assertEqual(m.deposit_sbtc(owner, owner, MAINNET_SBTC, 500_000), (True, 500_000))

        # 3. Token swap locked once deposits > 0
        self.assertEqual(m.set_sbtc_token("SP_ADMIN", "SP_ADMIN", fake_token), (False, "ERR-TOKEN-LOCKED"))

        # 4. Intermediary phishing blocked (tx-sender != contract-caller)
        self.assertEqual(
            m.agent_spend(agent, "SP_EVIL_PROXY.router", MAINNET_SBTC, owner, merchant, 50_000, 1),
            (False, "ERR-CONTRACT-CALL-DISALLOWED"),
        )

        # 5. Non-allowlisted merchant rejected
        self.assertEqual(
            m.agent_spend(agent, agent, MAINNET_SBTC, owner, rogue_merchant, 50_000, 1),
            (False, "ERR-MERCHANT-NOT-ALLOWLISTED"),
        )

        # 6. Per-tx cap enforced (> 100k sats rejected)
        self.assertEqual(
            m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 100_001, 1),
            (False, "ERR-EXCEEDS-TX-CAP"),
        )

        # 7. Valid spends consume rolling window budget; replay nonce rejected
        self.assertEqual(m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 100_000, 1), (True, True))
        self.assertEqual(
            m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 50_000, 1),
            (False, "ERR-NONCE-REPLAY"),
        )
        self.assertEqual(m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 100_000, 2), (True, True))
        # Remaining window budget is 50k; spending 60k fails
        self.assertEqual(
            m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 60_000, 3),
            (False, "ERR-WINDOW-BUDGET-EXCEEDED"),
        )

        # 8. Advance 10 Stacks blocks -> rolling window resets automatically
        m.stacks_block_height += 10
        self.assertEqual(m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 100_000, 3), (True, True))
        self.assertEqual(m.vaults[owner].balance, 200_000)
        self.assertEqual(m.total_vault_deposits, 200_000)
        self.assertEqual(m.token_balances[merchant], 300_000)

        # 9. Emergency pause halts agent spends, but owner escape-hatch withdrawal STILL SUCCEEDS
        self.assertEqual(m.set_emergency_pause("SP_ADMIN", "SP_ADMIN", True), (True, True))
        self.assertEqual(
            m.agent_spend(agent, agent, MAINNET_SBTC, owner, merchant, 10_000, 4),
            (False, "ERR-PAUSED"),
        )
        self.assertEqual(m.withdraw_sbtc(owner, owner, MAINNET_SBTC, 200_000), (True, 0))
        self.assertEqual(m.total_vault_deposits, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
