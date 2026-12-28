#!/usr/bin/env bash
# Executes the real Clarity contract on Clarinet's simnet (no Python model):
# deposit -> agent spend -> cap/budget/allowlist/replay/pause rejections -> owner withdraw.
# Usage: tests/simnet/smoke.sh [path-to-clarinet]   (run from repo root)
set -euo pipefail
CLARINET="${1:-clarinet}"
D=ST1PQHQKV0RJXZFY1DGX8MNSNYVE3VGZJSRTPGZGM   # devnet deployer (contract admin, merchant)
OWNER=ST1SJ3DTE5DN7X54YDH5D64R3BCB6A2AG2ZQ8YPD5 # devnet wallet_1 (vault owner)
AGENT=ST2CY5V39NHDPWSXMW9QDT3HC3GD6Q6XX4CFRK9AG # devnet wallet_2 (AI agent)
OTHER=ST2JHG361ZXG51QTKY2NQCVBPPRRE2KZB1HR05NNC # devnet wallet_3 (not allowlisted)
V="'$D.sbtc-agent-vault"; T="'$D.mock-sbtc"

steps=(
  # expression | expected output
  "(contract-call? $V set-sbtc-token $T)|(ok $T)"
  "::set_tx_sender $OWNER|tx-sender switched to $OWNER"
  "(contract-call? $T faucet u10000)|(ok true)"
  "(contract-call? $V configure-vault '$AGENT u1000 u1500 u10)|(ok true)"
  "(contract-call? $V set-merchant-allowed '$D true)|(ok true)"
  "(contract-call? $V deposit-sbtc $T u5000)|(ok u5000)"
  "(contract-call? $V agent-spend $T '$OWNER '$D u1000 u1 none)|(err u100)"
  "::set_tx_sender $D|tx-sender switched to $D"
  "(contract-call? $V set-sbtc-token '$D.sip-010-trait)|(err u114)"
  "::set_tx_sender $AGENT|tx-sender switched to $AGENT"
  "(contract-call? $V agent-spend $T '$OWNER '$D u1001 u1 none)|(err u109)"
  "(contract-call? $V agent-spend $T '$OWNER '$OTHER u10 u1 none)|(err u111)"
  "(contract-call? $V agent-spend $T '$OWNER '$D u1000 u1 none)|(ok true)"
  "(contract-call? $V agent-spend $T '$OWNER '$D u10 u1 none)|(err u112)"
  "(contract-call? $V agent-spend $T '$OWNER '$D u600 u2 none)|(err u110)"
  "(contract-call? $T get-balance '$D)|(ok u1000)"
  "::set_tx_sender $D|tx-sender switched to $D"
  "(contract-call? $V set-emergency-pause true)|(ok true)"
  "::set_tx_sender $AGENT|tx-sender switched to $AGENT"
  "(contract-call? $V agent-spend $T '$OWNER '$D u100 u3 none)|(err u102)"
  "::set_tx_sender $OWNER|tx-sender switched to $OWNER"
  "(contract-call? $V withdraw-sbtc $T u4001)|(err u108)"
  "(contract-call? $V withdraw-sbtc $T u4000)|(ok u0)"
  "(contract-call? $T get-balance '$OWNER)|(ok u9000)"
  "(contract-call? $V get-total-deposits)|u0"
)

args=(); expected=()
for s in "${steps[@]}"; do args+=(-e "${s%%|*}"); expected+=("${s#*|}"); done
mapfile -t got < <("$CLARINET" console "${args[@]}" 2>&1)

fail=0
for i in "${!expected[@]}"; do
  if [[ "${got[$i]:-<missing>}" != "${expected[$i]}" ]]; then
    echo "FAIL step $((i+1)): ${args[$((2*i+1))]}"; echo "  expected: ${expected[$i]}"; echo "  got:      ${got[$i]:-<missing>}"; fail=1
  fi
done
if [[ ${#got[@]} -ne ${#expected[@]} ]]; then echo "FAIL: ${#got[@]} output lines, expected ${#expected[@]}"; printf '%s\n' "${got[@]}"; fail=1; fi
[[ $fail -eq 0 ]] && echo "PASS: ${#expected[@]} simnet steps matched"
exit $fail
