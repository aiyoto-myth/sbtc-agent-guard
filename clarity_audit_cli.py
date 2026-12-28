#!/usr/bin/env python3
"""
clarity_audit_cli.py — Zero-Dependency Clarity 3 Static Invariant & Safety Analyzer.

Parses Stacks Clarity (.clar) smart contracts into a structured S-expression AST
with exact source spans and evaluates real Clarity security & invariant rules:

  CLR-001 [HIGH]     tx-sender authorization phishing (missing contract-caller / direct-caller check)
  CLR-002 [CRITICAL] Unchecked stx-transfer? / stx-transfer-memo? response return value
  CLR-003 [CRITICAL] Unchecked ft-transfer? / SIP-010 transfer response return value
  CLR-004 [HIGH]     Unguarded uint arithmetic subtraction underflow or addition/multiplication overflow
  CLR-005 [HIGH]     Unsafe as-contract asset transfer (missing amount bound, trait pinning, or recipient/caller guard)
  CLR-006 [CRITICAL] Missing caller access control on state-mutating public function
  CLR-007 [MEDIUM]   Deprecated Clarity 2 `block-height` used instead of `stacks-block-height` / `burn-block-height`

Usage:
  python3 clarity_audit_cli.py <file_or_dir> [--format text|json|sarif] [--fail-on low|medium|high|critical]
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple, Union


VERSION = "0.1.0"
U128_MAX = (1 << 128) - 1

SEVERITY_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


# ---------------------------------------------------------------------------
# AST & Lexer / Parser
# ---------------------------------------------------------------------------

class ClaritySyntaxError(Exception):
    def __init__(self, message: str, line: int, col: int, path: str = "<memory>"):
        super().__init__(f"{path}:{line}:{col}: {message}")
        self.message = message
        self.line = line
        self.col = col
        self.path = path


@dataclass
class Atom:
    value: str
    line: int
    col: int
    is_string: bool = False


@dataclass
class SList:
    items: List["Node"]
    line: int
    col: int


@dataclass
class STuple:
    items: List["Node"]
    line: int
    col: int


Node = Union[Atom, SList, STuple]


@dataclass
class Token:
    kind: str  # LPAREN, RPAREN, LBRACE, RBRACE, STRING, ATOM
    value: str
    line: int
    col: int


def tokenize(source: str, path: str = "<memory>") -> List[Token]:
    tokens: List[Token] = []
    n = len(source)
    i = 0
    line = 1
    col = 1

    while i < n:
        ch = source[i]

        # Newlines & whitespace
        if ch == "\n":
            i += 1
            line += 1
            col = 1
            continue
        if ch in " \t\r,":
            # In Clarity, commas are valid tuple separators and whitespace is delimiter
            i += 1
            col += 1
            continue

        # Line comment
        if ch == ";":
            while i < n and source[i] != "\n":
                i += 1
                col += 1
            continue

        # Delimiters
        if ch == "(":
            tokens.append(Token("LPAREN", "(", line, col))
            i += 1
            col += 1
            continue
        if ch == ")":
            tokens.append(Token("RPAREN", ")", line, col))
            i += 1
            col += 1
            continue
        if ch == "{":
            tokens.append(Token("LBRACE", "{", line, col))
            i += 1
            col += 1
            continue
        if ch == "}":
            tokens.append(Token("RBRACE", "}", line, col))
            i += 1
            col += 1
            continue

        # UTF-8 string literal u"..." or ASCII string literal "..."
        if ch == '"' or (ch == "u" and i + 1 < n and source[i + 1] == '"'):
            start_line, start_col = line, col
            prefix = ""
            if ch == "u":
                prefix = "u"
                i += 1
                col += 1
            i += 1  # consume opening "
            col += 1
            buf: List[str] = []
            closed = False
            while i < n:
                c = source[i]
                if c == "\\":
                    if i + 1 < n:
                        buf.append(c)
                        buf.append(source[i + 1])
                        i += 2
                        col += 2
                        continue
                if c == '"':
                    i += 1
                    col += 1
                    closed = True
                    break
                if c == "\n":
                    raise ClaritySyntaxError("Unterminated string literal", start_line, start_col, path)
                buf.append(c)
                i += 1
                col += 1
            if not closed:
                raise ClaritySyntaxError("Unterminated string literal", start_line, start_col, path)
            tokens.append(Token("STRING", f'{prefix}"{"".join(buf)}"', start_line, start_col))
            continue

        # Atom (symbol, uint, int, principal, trait ref, buffer, tuple key)
        start_line, start_col = line, col
        start_i = i
        while i < n and source[i] not in ' \t\r\n()[]{};",':
            i += 1
            col += 1
        val = source[start_i:i]
        if not val:
            raise ClaritySyntaxError(f"Unexpected character {ch!r}", line, col, path)
        tokens.append(Token("ATOM", val, start_line, start_col))

    return tokens


def parse_clarity(source: str, path: str = "<memory>") -> List[Node]:
    tokens = tokenize(source, path)
    pos = 0
    n = len(tokens)

    def parse_expr() -> Node:
        nonlocal pos
        tok = tokens[pos]
        if tok.kind == "LPAREN":
            pos += 1
            items: List[Node] = []
            while pos < n and tokens[pos].kind != "RPAREN":
                if tokens[pos].kind == "RBRACE":
                    raise ClaritySyntaxError("Unexpected '}' inside list", tokens[pos].line, tokens[pos].col, path)
                items.append(parse_expr())
            if pos >= n:
                raise ClaritySyntaxError("Unclosed '('", tok.line, tok.col, path)
            pos += 1  # consume ')'
            return SList(items=items, line=tok.line, col=tok.col)

        if tok.kind == "LBRACE":
            pos += 1
            items = []
            while pos < n and tokens[pos].kind != "RBRACE":
                if tokens[pos].kind == "RPAREN":
                    raise ClaritySyntaxError("Unexpected ')' inside tuple", tokens[pos].line, tokens[pos].col, path)
                items.append(parse_expr())
            if pos >= n:
                raise ClaritySyntaxError("Unclosed '{'", tok.line, tok.col, path)
            pos += 1  # consume '}'
            return STuple(items=items, line=tok.line, col=tok.col)

        if tok.kind in ("RPAREN", "RBRACE"):
            raise ClaritySyntaxError(f"Unexpected closing delimiter {tok.value!r}", tok.line, tok.col, path)

        pos += 1
        return Atom(value=tok.value, line=tok.line, col=tok.col, is_string=(tok.kind == "STRING"))

    forms: List[Node] = []
    while pos < n:
        forms.append(parse_expr())
    return forms


# ---------------------------------------------------------------------------
# AST Helpers
# ---------------------------------------------------------------------------

def is_atom(node: Node, value: Optional[str] = None) -> bool:
    if not isinstance(node, Atom) or node.is_string:
        return False
    return value is None or node.value == value


def head_symbol(node: Node) -> Optional[str]:
    if isinstance(node, SList) and node.items and isinstance(node.items[0], Atom) and not node.items[0].is_string:
        return node.items[0].value
    return None


def expr_repr(node: Node) -> str:
    if isinstance(node, Atom):
        return node.value
    if isinstance(node, SList):
        return "(" + " ".join(expr_repr(x) for x in node.items) + ")"
    if isinstance(node, STuple):
        return "{" + " ".join(expr_repr(x) for x in node.items) + "}"
    return ""


def parse_uint_literal(node: Node) -> Optional[int]:
    if isinstance(node, Atom) and not node.is_string and node.value.startswith("u") and node.value[1:].isdigit():
        return int(node.value[1:])
    return None


def parse_int_literal(node: Node) -> Optional[int]:
    if isinstance(node, Atom) and not node.is_string:
        s = node.value
        if s.isdigit() or (s.startswith("-") and s[1:].isdigit()):
            return int(s)
    return None


def walk_nodes(node: Node) -> List[Node]:
    out: List[Node] = [node]
    if isinstance(node, (SList, STuple)):
        for child in node.items:
            out.extend(walk_nodes(child))
    return out


def contains_symbol(node: Node, sym: str) -> bool:
    return any(is_atom(n, sym) for n in walk_nodes(node))


def contains_expr(node: Node, target_key: str) -> bool:
    return any(expr_repr(n) == target_key for n in walk_nodes(node))


def is_transfer_call(node: Node) -> Optional[str]:
    """Return transfer kind ('stx', 'ft', 'sip010') if node is an asset transfer call."""
    h = head_symbol(node)
    if h in ("stx-transfer?", "stx-transfer-memo?"):
        return "stx"
    if h == "ft-transfer?":
        return "ft"
    if h == "contract-call?" and isinstance(node, SList) and len(node.items) >= 3:
        fn_node = node.items[2]
        if is_atom(fn_node, "transfer") or is_atom(fn_node, "transfer-memo"):
            return "sip010"
    return None


# ---------------------------------------------------------------------------
# Finding & Rule Definitions
# ---------------------------------------------------------------------------

@dataclass
class Finding:
    rule_id: str
    rule_name: str
    severity: str
    file: str
    line: int
    col: int
    function: str
    message: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity,
            "file": self.file,
            "line": self.line,
            "col": self.col,
            "function": self.function,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass
class FunctionDef:
    kind: str  # define-public, define-private, define-read-only
    name: str
    params: List[Tuple[str, str]]  # (param_name, type_repr)
    trait_params: Set[str]
    body: List[Node]
    node: SList


@dataclass
class ContractContext:
    path: str
    forms: List[Node]
    constants: Dict[str, Node] = field(default_factory=dict)
    max_uint_constants: Set[str] = field(default_factory=set)
    functions: List[FunctionDef] = field(default_factory=list)


def extract_context(forms: List[Node], path: str) -> ContractContext:
    ctx = ContractContext(path=path, forms=forms)
    for form in forms:
        h = head_symbol(form)
        if h == "define-constant" and isinstance(form, SList) and len(form.items) >= 3:
            if isinstance(form.items[1], Atom):
                cname = form.items[1].value
                cval = form.items[2]
                ctx.constants[cname] = cval
                uval = parse_uint_literal(cval)
                if uval == U128_MAX:
                    ctx.max_uint_constants.add(cname)
        elif h in ("define-public", "define-private", "define-read-only") and isinstance(form, SList) and len(form.items) >= 3:
            sig = form.items[1]
            if isinstance(sig, SList) and sig.items and isinstance(sig.items[0], Atom):
                fname = sig.items[0].value
                params: List[Tuple[str, str]] = []
                trait_params: Set[str] = set()
                for p in sig.items[1:]:
                    if isinstance(p, SList) and len(p.items) >= 2 and isinstance(p.items[0], Atom):
                        pname = p.items[0].value
                        ptype = expr_repr(p.items[1])
                        params.append((pname, ptype))
                        if ptype.startswith("<") and ptype.endswith(">"):
                            trait_params.add(pname)
                ctx.functions.append(
                    FunctionDef(
                        kind=h,
                        name=fname,
                        params=params,
                        trait_params=trait_params,
                        body=form.items[2:],
                        node=form,
                    )
                )
    return ctx


# ---------------------------------------------------------------------------
# Rule Implementations
# ---------------------------------------------------------------------------

def _collect_assert_conds(body: Sequence[Node]) -> List[Node]:
    conds: List[Node] = []
    for expr in body:
        for n in walk_nodes(expr):
            if head_symbol(n) == "asserts!" and isinstance(n, SList) and len(n.items) >= 2:
                conds.append(n.items[1])
    return conds


def _is_direct_caller_pred(node: Node) -> bool:
    if head_symbol(node) == "is-eq" and isinstance(node, SList) and len(node.items) == 3:
        a, b = node.items[1], node.items[2]
        return (is_atom(a, "tx-sender") and is_atom(b, "contract-caller")) or (
            is_atom(a, "contract-caller") and is_atom(b, "tx-sender")
        )
    return False


def _has_direct_caller_assert(conds: Sequence[Node]) -> bool:
    for c in conds:
        for sub in walk_nodes(c):
            if _is_direct_caller_pred(sub):
                return True
    return False


def _collect_let_aliases(body: Sequence[Node]) -> Dict[str, str]:
    """Map simple let-bound variable names to canonical expression strings."""
    aliases: Dict[str, str] = {}
    for expr in body:
        for n in walk_nodes(expr):
            if head_symbol(n) == "let" and isinstance(n, SList) and len(n.items) >= 3:
                bindings = n.items[1]
                if isinstance(bindings, SList):
                    for b in bindings.items:
                        if isinstance(b, SList) and len(b.items) == 2 and isinstance(b.items[0], Atom):
                            aliases[b.items[0].value] = expr_repr(b.items[1])
    return aliases


def _equiv_keys(node: Node, aliases: Dict[str, str]) -> Set[str]:
    k = expr_repr(node)
    keys = {k}
    if k in aliases:
        keys.add(aliases[k])
    for var_name, target in aliases.items():
        if target == k:
            keys.add(var_name)
    return keys


# Clarity 1-3 `as-contract` and Clarity 4+ `as-contract?` (with asset allowances)
AS_CONTRACT_FORMS = ("as-contract", "as-contract?")


def check_clr_001_tx_sender_auth(ctx: ContractContext) -> List[Finding]:
    """CLR-001: tx-sender used for authorization without contract-caller / direct-caller check."""
    findings: List[Finding] = []
    for fn in ctx.functions:
        if fn.kind != "define-public":
            continue
        assert_conds = _collect_assert_conds(fn.body)
        if _has_direct_caller_assert(assert_conds):
            continue

        # Walk body, skipping inside (as-contract ...) where tx-sender means the contract itself
        def visit(node: Node, in_as_contract: bool = False) -> None:
            h = head_symbol(node)
            if h in AS_CONTRACT_FORMS:
                return
            if h == "is-eq" and isinstance(node, SList) and len(node.items) == 3:
                a, b = node.items[1], node.items[2]
                uses_tx = is_atom(a, "tx-sender") or is_atom(b, "tx-sender")
                uses_cc = is_atom(a, "contract-caller") or is_atom(b, "contract-caller")
                if uses_tx and not uses_cc:
                    findings.append(
                        Finding(
                            rule_id="CLR-001",
                            rule_name="tx-sender-auth-phishing",
                            severity="high",
                            file=ctx.path,
                            line=node.line,
                            col=node.col,
                            function=fn.name,
                            message=(
                                f"Public function '{fn.name}' authenticates using `tx-sender` "
                                f"({expr_repr(node)}) without enforcing `contract-caller` or "
                                f"`(asserts! (is-eq tx-sender contract-caller) ...)`."
                            ),
                            remediation=(
                                "Authorize against `contract-caller`, and for user-facing entrypoints "
                                "assert `(is-eq tx-sender contract-caller)` to block intermediary contract phishing."
                            ),
                        )
                    )
                    return
            if isinstance(node, (SList, STuple)):
                for child in node.items:
                    visit(child, in_as_contract)

        for expr in fn.body:
            visit(expr)
    return findings


def check_clr_002_and_003_unchecked_transfers(ctx: ContractContext) -> List[Finding]:
    """CLR-002 (stx-transfer?) & CLR-003 (ft-transfer? / SIP-010 transfer) unchecked return values."""
    findings: List[Finding] = []
    check_wrappers = {
        "try!",
        "unwrap!",
        "unwrap-panic",
        "unwrap-err!",
        "unwrap-err-panic",
        "is-ok",
        "is-err",
    }

    for fn in ctx.functions:
        # Track let-bound response variables that hold a transfer call
        def analyze(
            node: Node,
            is_tail: bool,
            is_checked: bool,
            checked_vars: Set[str],
        ) -> None:
            tkind = is_transfer_call(node)
            if tkind is not None:
                if not is_checked and not is_tail:
                    if tkind == "stx":
                        findings.append(
                            Finding(
                                rule_id="CLR-002",
                                rule_name="unchecked-stx-transfer",
                                severity="critical",
                                file=ctx.path,
                                line=node.line,
                                col=node.col,
                                function=fn.name,
                                message=(
                                    f"Unchecked `{head_symbol(node)}` return value in '{fn.name}': "
                                    "failed STX transfer response is silently discarded."
                                ),
                                remediation=(
                                    "Wrap the transfer call in `(try! ...)` or `(unwrap! ... ERR)` "
                                    "so the transaction aborts cleanly if the transfer fails."
                                ),
                            )
                        )
                    else:
                        call_label = "ft-transfer?" if tkind == "ft" else "SIP-010 transfer"
                        findings.append(
                            Finding(
                                rule_id="CLR-003",
                                rule_name="unchecked-ft-transfer",
                                severity="critical",
                                file=ctx.path,
                                line=node.line,
                                col=node.col,
                                function=fn.name,
                                message=(
                                    f"Unchecked {call_label} return value in '{fn.name}': "
                                    "failed fungible token / sBTC transfer response is silently discarded."
                                ),
                                remediation=(
                                    "Wrap the transfer call in `(try! ...)` or handle it with `match` "
                                    "before committing state transitions."
                                ),
                            )
                        )
                return

            if not isinstance(node, SList) or not node.items:
                if isinstance(node, STuple):
                    for c in node.items:
                        analyze(c, is_tail=False, is_checked=False, checked_vars=checked_vars)
                return

            h = head_symbol(node)

            if h in check_wrappers:
                for arg in node.items[1:]:
                    analyze(arg, is_tail=False, is_checked=True, checked_vars=checked_vars)
                return

            if h in AS_CONTRACT_FORMS:
                for idx, arg in enumerate(node.items[1:]):
                    last = idx == len(node.items) - 2
                    analyze(arg, is_tail=(is_tail and last), is_checked=(is_checked and last), checked_vars=checked_vars)
                return

            if h == "begin":
                for idx, arg in enumerate(node.items[1:]):
                    last = idx == len(node.items) - 2
                    analyze(arg, is_tail=(is_tail and last), is_checked=(is_checked and last), checked_vars=checked_vars)
                return

            if h == "if" and len(node.items) == 4:
                analyze(node.items[1], is_tail=False, is_checked=False, checked_vars=checked_vars)
                analyze(node.items[2], is_tail=is_tail, is_checked=is_checked, checked_vars=checked_vars)
                analyze(node.items[3], is_tail=is_tail, is_checked=is_checked, checked_vars=checked_vars)
                return

            if h == "match" and len(node.items) >= 4:
                analyze(node.items[1], is_tail=False, is_checked=True, checked_vars=checked_vars)
                # ok/some branch body is item[3]; err/none branch body is item[5] (for response) or item[4] (for optional)
                for b_idx in range(3, len(node.items)):
                    if b_idx in (3, 4, 5):
                        analyze(node.items[b_idx], is_tail=is_tail, is_checked=is_checked, checked_vars=checked_vars)
                return

            if h == "let" and len(node.items) >= 3 and isinstance(node.items[1], SList):
                bindings = node.items[1].items
                body_exprs = node.items[2:]
                # Determine which bound variable names are checked or returned in body
                used_checked: Set[str] = set()
                for b_expr in body_exprs:
                    for sub in walk_nodes(b_expr):
                        sh = head_symbol(sub)
                        if sh in check_wrappers or sh == "match":
                            if isinstance(sub, SList) and len(sub.items) >= 2 and isinstance(sub.items[1], Atom):
                                used_checked.add(sub.items[1].value)
                if body_exprs and is_tail and isinstance(body_exprs[-1], Atom):
                    used_checked.add(body_exprs[-1].value)

                for b in bindings:
                    if isinstance(b, SList) and len(b.items) == 2 and isinstance(b.items[0], Atom):
                        vname = b.items[0].value
                        v_checked = vname in used_checked
                        analyze(b.items[1], is_tail=False, is_checked=v_checked, checked_vars=checked_vars | used_checked)
                for idx, b_expr in enumerate(body_exprs):
                    last = idx == len(body_exprs) - 1
                    analyze(b_expr, is_tail=(is_tail and last), is_checked=(is_checked and last), checked_vars=checked_vars)
                return

            for arg in node.items[1:]:
                analyze(arg, is_tail=False, is_checked=False, checked_vars=checked_vars)

        for idx, expr in enumerate(fn.body):
            analyze(expr, is_tail=(idx == len(fn.body) - 1), is_checked=False, checked_vars=set())

    return findings


def _extract_guards_from_cond(
    cond: Node,
    aliases: Dict[str, str],
    max_uint_names: Set[str],
) -> Tuple[Set[Tuple[str, str]], Set[str], Set[Tuple[str, str]]]:
    """
    Extract:
      - ge_pairs: {(A_key, B_key)} meaning A >= B is guaranteed (safe for (- A B))
      - upper_bounded: {X_key} meaning X has an explicit upper bound (<= / <)
      - add_safe_pairs: {(A_key, B_key)} meaning (+ A B) is guaranteed not to overflow
    """
    ge_pairs: Set[Tuple[str, str]] = set()
    upper_bounded: Set[str] = set()
    add_safe_pairs: Set[Tuple[str, str]] = set()

    for sub in walk_nodes(cond):
        h = head_symbol(sub)
        if not isinstance(sub, SList) or len(sub.items) != 3:
            continue
        lhs, rhs = sub.items[1], sub.items[2]
        lhs_keys = _equiv_keys(lhs, aliases)
        rhs_keys = _equiv_keys(rhs, aliases)

        if h in (">=", ">"):
            for lk in lhs_keys:
                for rk in rhs_keys:
                    ge_pairs.add((lk, rk))
            upper_bounded.update(rhs_keys)
            # Check (>= (- CAP A) B) -> (+ A B) <= CAP
            if head_symbol(lhs) == "-" and isinstance(lhs, SList) and len(lhs.items) == 3:
                sub_rhs_keys = _equiv_keys(lhs.items[2], aliases)
                for ak in sub_rhs_keys:
                    for bk in rhs_keys:
                        add_safe_pairs.add((ak, bk))
                        add_safe_pairs.add((bk, ak))

        elif h in ("<=", "<"):
            for lk in lhs_keys:
                for rk in rhs_keys:
                    ge_pairs.add((rk, lk))
            upper_bounded.update(lhs_keys)
            # Check (<= B (- CAP A)) or (<= B (- MAX-UINT A)) -> (+ A B) <= CAP
            if head_symbol(rhs) == "-" and isinstance(rhs, SList) and len(rhs.items) == 3:
                sub_rhs_keys = _equiv_keys(rhs.items[2], aliases)
                for ak in sub_rhs_keys:
                    for bk in lhs_keys:
                        add_safe_pairs.add((ak, bk))
                        add_safe_pairs.add((bk, ak))

    return ge_pairs, upper_bounded, add_safe_pairs


def check_clr_004_unguarded_arithmetic(ctx: ContractContext) -> List[Finding]:
    """CLR-004: Unguarded uint subtraction underflow or addition/multiplication overflow."""
    findings: List[Finding] = []
    max_uint_names = set(ctx.max_uint_constants) | {"MAX-UINT"}

    for fn in ctx.functions:
        aliases = _collect_let_aliases(fn.body)
        assert_conds = _collect_assert_conds(fn.body)

        base_ge: Set[Tuple[str, str]] = set()
        base_upper: Set[str] = set()
        base_add_safe: Set[Tuple[str, str]] = set()
        for c in assert_conds:
            ge, ub, adds = _extract_guards_from_cond(c, aliases, max_uint_names)
            base_ge |= ge
            base_upper |= ub
            base_add_safe |= adds

        def visit(
            node: Node,
            ge_pairs: Set[Tuple[str, str]],
            upper_bounded: Set[str],
            add_safe: Set[Tuple[str, str]],
        ) -> None:
            if not isinstance(node, SList) or not node.items:
                if isinstance(node, STuple):
                    for child in node.items:
                        visit(child, ge_pairs, upper_bounded, add_safe)
                return

            h = head_symbol(node)

            # Propagate branch guards into `if` then-branch
            if h == "if" and len(node.items) == 4:
                cond_node, then_node, else_node = node.items[1], node.items[2], node.items[3]
                visit(cond_node, ge_pairs, upper_bounded, add_safe)
                c_ge, c_ub, c_add = _extract_guards_from_cond(cond_node, aliases, max_uint_names)
                visit(then_node, ge_pairs | c_ge, upper_bounded | c_ub, add_safe | c_add)
                visit(else_node, ge_pairs, upper_bounded, add_safe)
                return

            if h == "-" and len(node.items) == 3:
                lhs, rhs = node.items[1], node.items[2]
                lhs_u = parse_uint_literal(lhs)
                rhs_u = parse_uint_literal(rhs)
                lhs_is_max = (isinstance(lhs, Atom) and lhs.value in max_uint_names) or (lhs_u == U128_MAX)
                safe_const = (rhs_u == 0) or lhs_is_max or (lhs_u is not None and rhs_u is not None and lhs_u >= rhs_u)

                if not safe_const:
                    lhs_keys = _equiv_keys(lhs, aliases)
                    rhs_keys = _equiv_keys(rhs, aliases)
                    guarded = any((lk, rk) in ge_pairs for lk in lhs_keys for rk in rhs_keys)
                    if not guarded:
                        findings.append(
                            Finding(
                                rule_id="CLR-004",
                                rule_name="unguarded-arithmetic",
                                severity="high",
                                file=ctx.path,
                                line=node.line,
                                col=node.col,
                                function=fn.name,
                                message=(
                                    f"Unguarded subtraction `{expr_repr(node)}` in '{fn.name}' "
                                    "can abort on uint underflow without a prior `>=` / `<=` guard."
                                ),
                                remediation=(
                                    f"Add `(asserts! (>= {expr_repr(lhs)} {expr_repr(rhs)}) ERR-UNDERFLOW)` "
                                    f"(or `(<= {expr_repr(rhs)} {expr_repr(lhs)})`) before subtracting."
                                ),
                            )
                        )

            elif h in ("+", "*") and len(node.items) == 3 and fn.kind == "define-public":
                lhs, rhs = node.items[1], node.items[2]
                lhs_u = parse_uint_literal(lhs)
                rhs_u = parse_uint_literal(rhs)
                both_const = lhs_u is not None and rhs_u is not None
                zero_op = (h == "+" and (lhs_u == 0 or rhs_u == 0)) or (h == "*" and (lhs_u in (0, 1) or rhs_u in (0, 1)))
                if not both_const and not zero_op:
                    lhs_keys = _equiv_keys(lhs, aliases)
                    rhs_keys = _equiv_keys(rhs, aliases)
                    explicit_add_safe = (
                        h == "+"
                        and any((lk, rk) in add_safe for lk in lhs_keys for rk in rhs_keys)
                    )
                    # Also safe if both operands are explicitly upper-bounded or one is a small constant and the other is upper-bounded
                    lhs_bounded = (lhs_u is not None and lhs_u < (1 << 64)) or bool(lhs_keys & upper_bounded)
                    rhs_bounded = (rhs_u is not None and rhs_u < (1 << 64)) or bool(rhs_keys & upper_bounded)
                    if not explicit_add_safe and not (lhs_bounded and rhs_bounded):
                        findings.append(
                            Finding(
                                rule_id="CLR-004",
                                rule_name="unguarded-arithmetic",
                                severity="high",
                                file=ctx.path,
                                line=node.line,
                                col=node.col,
                                function=fn.name,
                                message=(
                                    f"Unguarded arithmetic `{expr_repr(node)}` in '{fn.name}' "
                                    "lacks an overflow/headroom guard and may abort on u128 overflow."
                                ),
                                remediation=(
                                    "Assert headroom against `MAX-UINT` or a bounded cap before adding/multiplying, "
                                    "e.g. `(asserts! (<= amount (- MAX-UINT balance)) ERR-OVERFLOW)`."
                                ),
                            )
                        )

            for child in node.items[1:]:
                visit(child, ge_pairs, upper_bounded, add_safe)

        for expr in fn.body:
            visit(expr, base_ge, base_upper, base_add_safe)

    return findings


def check_clr_005_post_condition_as_contract(ctx: ContractContext) -> List[Finding]:
    """CLR-005: Unsafe as-contract asset transfer violating post-condition safety invariants."""
    findings: List[Finding] = []

    for fn in ctx.functions:
        aliases = _collect_let_aliases(fn.body)
        assert_conds = _collect_assert_conds(fn.body)
        _, upper_bounded, _ = _extract_guards_from_cond(SList(assert_conds, 0, 0), aliases, ctx.max_uint_constants)

        # Also recognize equality guards on amount: (is-eq amount ...)
        eq_bounded: Set[str] = set()
        contract_of_pinned: Set[str] = set()
        has_caller_check = False
        checked_recipients: Set[str] = set()

        for c in assert_conds:
            if contains_symbol(c, "contract-caller") or contains_symbol(c, "tx-sender"):
                has_caller_check = True
            for sub in walk_nodes(c):
                sh = head_symbol(sub)
                if sh == "is-eq" and isinstance(sub, SList) and len(sub.items) == 3:
                    eq_bounded |= _equiv_keys(sub.items[1], aliases)
                    eq_bounded |= _equiv_keys(sub.items[2], aliases)
                if sh == "contract-of" and isinstance(sub, SList) and len(sub.items) == 2 and isinstance(sub.items[1], Atom):
                    contract_of_pinned.add(sub.items[1].value)
                if sh == "map-get?" and isinstance(sub, SList):
                    for n in walk_nodes(sub):
                        if isinstance(n, Atom):
                            checked_recipients.add(n.value)

        # Variables bound to contract-caller (self-withdrawal) are trusted recipients
        self_recipients: Set[str] = {"contract-caller"}
        for var_name, target in aliases.items():
            if target == "contract-caller":
                self_recipients.add(var_name)

        for expr in fn.body:
            for node in walk_nodes(expr):
                if head_symbol(node) not in AS_CONTRACT_FORMS:
                    continue
                for inner in walk_nodes(node):
                    tkind = is_transfer_call(inner)
                    if tkind is None or not isinstance(inner, SList):
                        continue

                    missing: List[str] = []
                    amount_node: Optional[Node] = None
                    recipient_node: Optional[Node] = None
                    token_param: Optional[str] = None

                    if tkind == "stx" and len(inner.items) >= 4:
                        # (stx-transfer? amount sender recipient)
                        amount_node = inner.items[1]
                        recipient_node = inner.items[3]
                    elif tkind == "ft" and len(inner.items) >= 5:
                        # (ft-transfer? asset amount sender recipient)
                        amount_node = inner.items[2]
                        recipient_node = inner.items[4]
                    elif tkind == "sip010" and len(inner.items) >= 6:
                        # (contract-call? token transfer amount sender recipient memo)
                        if isinstance(inner.items[1], Atom):
                            token_param = inner.items[1].value
                        amount_node = inner.items[3]
                        recipient_node = inner.items[5]

                    # 1. Amount must have an explicit upper bound or equality guard
                    if amount_node is not None and parse_uint_literal(amount_node) is None:
                        akeys = _equiv_keys(amount_node, aliases)
                        if not (akeys & (upper_bounded | eq_bounded)):
                            missing.append(f"unbounded transfer amount `{expr_repr(amount_node)}`")

                    # 2. Trait-dispatched SIP-010 token must be pinned via (contract-of token)
                    if token_param is not None and token_param in fn.trait_params:
                        if token_param not in contract_of_pinned:
                            missing.append(f"unpinned SIP-010 trait `{token_param}` (missing `(contract-of {token_param})` assertion)")

                    # 3. Caller authorization / recipient validation
                    recipient_ok = has_caller_check
                    if recipient_node is not None and isinstance(recipient_node, Atom):
                        if recipient_node.value not in self_recipients and recipient_node.value not in checked_recipients and not has_caller_check:
                            recipient_ok = False
                    if not recipient_ok:
                        missing.append("missing caller authorization or recipient allowlist check")

                    if missing:
                        findings.append(
                            Finding(
                                rule_id="CLR-005",
                                rule_name="unsafe-post-condition-as-contract",
                                severity="high",
                                file=ctx.path,
                                line=inner.line,
                                col=inner.col,
                                function=fn.name,
                                message=(
                                    f"Unsafe `as-contract` transfer in '{fn.name}': "
                                    + "; ".join(missing)
                                    + "."
                                ),
                                remediation=(
                                    "Enforce explicit amount caps/balance checks, pin dynamic SIP-010 traits "
                                    "with `(asserts! (is-eq (contract-of token) PINNED-TOKEN) ...)`, and "
                                    "authorize callers/recipients so post-conditions cannot be bypassed."
                                ),
                            )
                        )

    return findings


def check_clr_006_missing_access_control(ctx: ContractContext) -> List[Finding]:
    """CLR-006: Public function mutates contract state without any caller authorization check."""
    findings: List[Finding] = []
    mutators = {"var-set", "map-set", "map-delete", "map-insert"}

    for fn in ctx.functions:
        if fn.kind != "define-public":
            continue

        mutator_nodes: List[Node] = []
        for expr in fn.body:
            for n in walk_nodes(expr):
                if head_symbol(n) in mutators:
                    mutator_nodes.append(n)
                elif head_symbol(n) in AS_CONTRACT_FORMS:
                    for inner in walk_nodes(n):
                        if is_transfer_call(inner) is not None:
                            mutator_nodes.append(inner)

        if not mutator_nodes:
            continue

        assert_conds = _collect_assert_conds(fn.body)
        has_caller_assert = any(
            contains_symbol(c, "contract-caller") or contains_symbol(c, "tx-sender")
            for c in assert_conds
        )
        # Also allow `if`/`match` guards comparing contract-caller / tx-sender
        if not has_caller_assert:
            for expr in fn.body:
                for n in walk_nodes(expr):
                    if head_symbol(n) == "is-eq" and (
                        contains_symbol(n, "contract-caller") or contains_symbol(n, "tx-sender")
                    ):
                        has_caller_assert = True
                        break

        if not has_caller_assert:
            first_mut = mutator_nodes[0]
            findings.append(
                Finding(
                    rule_id="CLR-006",
                    rule_name="missing-access-control",
                    severity="critical",
                    file=ctx.path,
                    line=first_mut.line,
                    col=first_mut.col,
                    function=fn.name,
                    message=(
                        f"Public function '{fn.name}' mutates state via `{head_symbol(first_mut)}` "
                        "without any `contract-caller` or `tx-sender` authorization check."
                    ),
                    remediation=(
                        "Add explicit caller authorization such as "
                        "`(asserts! (is-eq contract-caller CONTRACT-OWNER) ERR-UNAUTHORIZED)` "
                        "and `(asserts! (is-eq tx-sender contract-caller) ERR-CONTRACT-CALL-DISALLOWED)`."
                    ),
                )
            )

    return findings


def check_clr_007_deprecated_block_height(ctx: ContractContext) -> List[Finding]:
    """CLR-007: Deprecated Clarity 2 `block-height` keyword in Clarity 3 contract."""
    findings: List[Finding] = []
    for fn in ctx.functions:
        for expr in fn.body:
            for n in walk_nodes(expr):
                if is_atom(n, "block-height"):
                    findings.append(
                        Finding(
                            rule_id="CLR-007",
                            rule_name="deprecated-block-height",
                            severity="medium",
                            file=ctx.path,
                            line=n.line,
                            col=n.col,
                            function=fn.name,
                            message=(
                                f"Deprecated Clarity 2 keyword `block-height` used in '{fn.name}'."
                            ),
                            remediation=(
                                "Replace `block-height` with `stacks-block-height` (Stacks blocks) "
                                "or `burn-block-height` (Bitcoin L1 blocks) for Clarity 3 / Nakamoto."
                            ),
                        )
                    )
    return findings


# ---------------------------------------------------------------------------
# Engine & Output Formatters
# ---------------------------------------------------------------------------

ALL_RULES = [
    check_clr_001_tx_sender_auth,
    check_clr_002_and_003_unchecked_transfers,
    check_clr_004_unguarded_arithmetic,
    check_clr_005_post_condition_as_contract,
    check_clr_006_missing_access_control,
    check_clr_007_deprecated_block_height,
]


def analyze_source(source: str, path: str = "<memory>") -> List[Finding]:
    forms = parse_clarity(source, path)
    ctx = extract_context(forms, path)
    findings: List[Finding] = []
    for rule_fn in ALL_RULES:
        findings.extend(rule_fn(ctx))
    findings.sort(key=lambda f: (f.file, f.line, f.col, f.rule_id))
    return findings


def analyze_path(target: Path) -> Tuple[List[Path], List[Finding]]:
    files: List[Path]
    if target.is_file():
        files = [target]
    elif target.is_dir():
        files = sorted(target.rglob("*.clar"))
    else:
        raise FileNotFoundError(f"Path not found: {target}")

    all_findings: List[Finding] = []
    for fpath in files:
        source = fpath.read_text(encoding="utf-8")
        all_findings.extend(analyze_source(source, str(fpath)))
    return files, all_findings


def format_text(files: Sequence[Path], findings: Sequence[Finding]) -> str:
    lines: List[str] = []
    lines.append(f"Clarity Audit CLI v{VERSION} — scanned {len(files)} contract file(s)")
    lines.append("=" * 72)
    if not findings:
        lines.append("PASS: 0 security/invariant findings detected.")
        return "\n".join(lines)

    for f in findings:
        lines.append(
            f"[{f.severity.upper():8s}] {f.rule_id} ({f.rule_name}) "
            f"{f.file}:{f.line}:{f.col} in `{f.function}`"
        )
        lines.append(f"  Issue:       {f.message}")
        lines.append(f"  Remediation: {f.remediation}")
    lines.append("-" * 72)
    counts: Dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{k}={counts[k]}" for k in ("critical", "high", "medium", "low") if k in counts)
    lines.append(f"Total findings: {len(findings)} ({summary})")
    return "\n".join(lines)


def format_sarif(files: Sequence[Path], findings: Sequence[Finding]) -> str:
    level_map = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
    }
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "clarity-audit-cli",
                        "version": VERSION,
                        "informationUri": "https://github.com/aiyoto-myth/sbtc-agent-guard",
                    }
                },
                "results": [
                    {
                        "ruleId": f.rule_id,
                        "level": level_map.get(f.severity, "warning"),
                        "message": {"text": f"{f.message} Remediation: {f.remediation}"},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {"uri": f.file},
                                    "region": {"startLine": f.line, "startColumn": f.col},
                                }
                            }
                        ],
                    }
                    for f in findings
                ],
            }
        ],
    }
    return json.dumps(sarif, indent=2)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="clarity_audit_cli",
        description="Zero-dependency Clarity 3 Static Invariant & Safety Linter CLI",
    )
    parser.add_argument("target", help="Path to a .clar contract file or directory to scan")
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="Output report format (default: text)",
    )
    parser.add_argument(
        "--fail-on",
        choices=("low", "medium", "high", "critical"),
        default="low",
        help="Exit non-zero if any finding meets or exceeds this severity (default: low)",
    )
    args = parser.parse_args(argv)

    try:
        files, findings = analyze_path(Path(args.target))
    except (FileNotFoundError, ClaritySyntaxError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    if args.format == "text":
        print(format_text(files, findings))
    elif args.format == "json":
        payload = {
            "tool": "clarity-audit-cli",
            "version": VERSION,
            "files_scanned": [str(p) for p in files],
            "finding_count": len(findings),
            "findings": [f.to_dict() for f in findings],
        }
        print(json.dumps(payload, indent=2))
    elif args.format == "sarif":
        print(format_sarif(files, findings))

    threshold = SEVERITY_ORDER[args.fail_on]
    failing = [f for f in findings if SEVERITY_ORDER.get(f.severity, 0) >= threshold]
    return 1 if failing else 0


if __name__ == "__main__":
    sys.exit(main())
