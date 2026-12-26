#!/usr/bin/env python3
"""
Unit & Integration Test Suite for Clarity 3 sBTC Agent Vault & Static Safety Analyzer.

Verifies:
  1. Clean Clarity 3 contracts (`sbtc-agent-vault.clar` & `sip-010-trait.clar`) -> 0 findings.
  2. Structural & security invariants of `sbtc-agent-vault.clar` (owner custody, spend caps,
     rolling block-window budget, merchant allowlist, replay-nonce tracking, emergency pause
     with owner escape hatch, pinned mainnet sBTC default).
  3. All 6 intentionally buggy Clarity fixtures -> 6/6 caught with exact expected rule IDs.
  4. Additional edge cases (native ft-transfer?, u128 addition overflow, deprecated Clarity 2
     `block-height`, syntax error diagnostics).
  5. End-to-end CLI execution (text, JSON, SARIF 2.1.0 formats and exit codes).
"""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR))

import clarity_audit_cli as cli  # noqa: E402


CONTRACTS_DIR = ROOT_DIR / "contracts"
VAULT_CONTRACT = CONTRACTS_DIR / "sbtc-agent-vault.clar"
TRAIT_CONTRACT = CONTRACTS_DIR / "traits" / "sip-010-trait.clar"
FIXTURES_DIR = ROOT_DIR / "tests" / "fixtures"
CLI_SCRIPT = ROOT_DIR / "clarity_audit_cli.py"


class TestCleanContracts(unittest.TestCase):
    def test_sbtc_agent_vault_has_zero_findings(self) -> None:
        source = VAULT_CONTRACT.read_text(encoding="utf-8")
        findings = cli.analyze_source(source, str(VAULT_CONTRACT))
        self.assertEqual(
            findings,
            [],
            f"Expected 0 findings on clean sbtc-agent-vault.clar, got: {findings}",
        )

    def test_sip010_trait_has_zero_findings(self) -> None:
        source = TRAIT_CONTRACT.read_text(encoding="utf-8")
        findings = cli.analyze_source(source, str(TRAIT_CONTRACT))
        self.assertEqual(findings, [])

    def test_contracts_directory_scan_zero_findings(self) -> None:
        files, findings = cli.analyze_path(CONTRACTS_DIR)
        self.assertEqual(len(files), 2)
        self.assertEqual(findings, [])

    def test_vault_structural_invariants(self) -> None:
        source = VAULT_CONTRACT.read_text(encoding="utf-8")
        forms = cli.parse_clarity(source, str(VAULT_CONTRACT))
        ctx = cli.extract_context(forms, str(VAULT_CONTRACT))

        fn_map = {fn.name: fn for fn in ctx.functions}
        expected_public = {
            "set-emergency-pause",
            "set-sbtc-token",
            "configure-vault",
            "set-vault-paused",
            "set-merchant-allowed",
            "deposit-sbtc",
            "withdraw-sbtc",
            "agent-spend",
        }
        expected_readonly = {
            "get-vault",
            "is-merchant-allowed",
            "is-nonce-used",
            "get-nonce-record",
            "get-remaining-window-budget",
            "is-paused",
            "get-sbtc-token",
            "get-total-deposits",
        }
        self.assertTrue(expected_public.issubset(fn_map.keys()))
        self.assertTrue(expected_readonly.issubset(fn_map.keys()))

        # Owner escape-hatch invariant: withdraw-sbtc MUST NOT check emergency-paused
        withdraw_fn = fn_map["withdraw-sbtc"]
        withdraw_repr = " ".join(cli.expr_repr(e) for e in withdraw_fn.body)
        self.assertNotIn("emergency-paused", withdraw_repr)

        # Agent spend MUST enforce pause, allowlist, nonce replay, per-tx cap, rolling window
        spend_fn = fn_map["agent-spend"]
        spend_repr = " ".join(cli.expr_repr(e) for e in spend_fn.body)
        for required_symbol in (
            "emergency-paused",
            "merchant-allowlist",
            "used-nonces",
            "max-per-tx",
            "window-cap",
            "window-blocks",
            "stacks-block-height",
            "contract-of",
        ):
            self.assertIn(required_symbol, spend_repr)

        # Mainnet official sBTC token pinned as default
        self.assertIn("SM3VDXK3WZZSA84XXFKAFAF15NNZX32CTSG82JFQ4.sbtc-token", source)


class TestBuggyFixturesSixOfSix(unittest.TestCase):
    EXPECTED_FIXTURES = [
        ("vuln_01_tx_sender_auth.clar", "CLR-001", "high", "set-treasury"),
        ("vuln_02_unchecked_stx_transfer.clar", "CLR-002", "critical", "pay-invoice"),
        ("vuln_03_unchecked_ft_transfer.clar", "CLR-003", "critical", "record-sbtc-payment"),
        ("vuln_04_unguarded_subtraction.clar", "CLR-004", "high", "deduct-credit"),
        ("vuln_05_post_condition_as_contract_unbounded.clar", "CLR-005", "high", "agent-payout"),
        ("vuln_06_missing_access_control_admin.clar", "CLR-006", "critical", "set-protocol-fee"),
    ]

    def test_all_six_fixtures_exist_and_caught(self) -> None:
        caught = 0
        for filename, expected_rule, expected_sev, expected_fn in self.EXPECTED_FIXTURES:
            with self.subTest(fixture=filename):
                fpath = FIXTURES_DIR / filename
                self.assertTrue(fpath.is_file(), f"Missing fixture: {fpath}")
                findings = cli.analyze_source(fpath.read_text(encoding="utf-8"), str(fpath))
                rule_ids = [f.rule_id for f in findings]
                self.assertIn(
                    expected_rule,
                    rule_ids,
                    f"Fixture {filename} did not trigger {expected_rule}; got {findings}",
                )
                matching = [f for f in findings if f.rule_id == expected_rule]
                self.assertEqual(matching[0].severity, expected_sev)
                self.assertEqual(matching[0].function, expected_fn)
                self.assertGreater(matching[0].line, 0)
                caught += 1
        self.assertEqual(caught, 6)


class TestAdditionalRulesAndParser(unittest.TestCase):
    def test_native_ft_transfer_unchecked(self) -> None:
        src = """
        (define-fungible-token test-sbtc)
        (define-constant ERR-CALLER (err u1))
        (define-public (send-it (recipient principal) (amount uint))
          (begin
            (asserts! (is-eq tx-sender contract-caller) ERR-CALLER)
            (ft-transfer? test-sbtc amount contract-caller recipient)
            (ok true)
          )
        )
        """
        findings = cli.analyze_source(src, "inline_ft.clar")
        self.assertIn("CLR-003", [f.rule_id for f in findings])

    def test_unguarded_addition_overflow(self) -> None:
        src = """
        (define-constant ERR-CALLER (err u1))
        (define-data-var total uint u0)
        (define-public (add-unbounded (amount uint))
          (begin
            (asserts! (is-eq tx-sender contract-caller) ERR-CALLER)
            (var-set total (+ (var-get total) amount))
            (ok true)
          )
        )
        """
        findings = cli.analyze_source(src, "inline_overflow.clar")
        self.assertIn("CLR-004", [f.rule_id for f in findings])

    def test_deprecated_clarity2_block_height(self) -> None:
        src = """
        (define-read-only (legacy-height)
          (ok block-height)
        )
        """
        findings = cli.analyze_source(src, "inline_block_height.clar")
        self.assertEqual([f.rule_id for f in findings], ["CLR-007"])

    def test_syntax_error_unbalanced_paren(self) -> None:
        with self.assertRaises(cli.ClaritySyntaxError):
            cli.parse_clarity("(define-public (broken (x uint)) (ok x)", "broken.clar")

    def test_syntax_error_unterminated_string(self) -> None:
        with self.assertRaises(cli.ClaritySyntaxError):
            cli.parse_clarity('(define-constant BAD "unterminated)', "broken_str.clar")


class TestCLIEndToEnd(unittest.TestCase):
    def _run_cli(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(CLI_SCRIPT), *args],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_clean_contract_exits_zero(self) -> None:
        res = self._run_cli(str(CONTRACTS_DIR))
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertIn("PASS: 0 security/invariant findings detected.", res.stdout)

    def test_cli_json_on_fixtures_exits_one_and_reports_six_rules(self) -> None:
        res = self._run_cli(str(FIXTURES_DIR), "--format", "json")
        self.assertEqual(res.returncode, 1)
        data = json.loads(res.stdout)
        self.assertEqual(len(data["files_scanned"]), 6)
        found_rules = {f["rule_id"] for f in data["findings"]}
        self.assertEqual(
            found_rules,
            {"CLR-001", "CLR-002", "CLR-003", "CLR-004", "CLR-005", "CLR-006"},
        )

    def test_cli_sarif_schema_output(self) -> None:
        res = self._run_cli(str(FIXTURES_DIR), "--format", "sarif")
        self.assertEqual(res.returncode, 1)
        sarif = json.loads(res.stdout)
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertEqual(len(sarif["runs"]), 1)
        results = sarif["runs"][0]["results"]
        self.assertGreaterEqual(len(results), 6)

    def test_cli_missing_path_exits_two(self) -> None:
        res = self._run_cli(str(ROOT_DIR / "does_not_exist.clar"))
        self.assertEqual(res.returncode, 2)


if __name__ == "__main__":
    unittest.main(verbosity=2)
