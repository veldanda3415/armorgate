"""Deterministic action guard (PLAN.md §4.7) — the thesis component.

Content screeners judge text. This judges *actions*: a clean-looking
"pay this invoice" is checked against rules, not against a classifier.
Usable standalone: `evaluate_action(tool, args, rules)`.
"""
from __future__ import annotations

import difflib
import json
import re
import time
from collections import defaultdict
from pathlib import Path
from typing import Any

import yaml

from armorgate.verdict import ActionDecision


def load_rules(path: str | Path) -> dict[str, Any]:
    with open(path) as f:
        return yaml.safe_load(f) or {}


def _parse_args(args: Any) -> dict[str, Any] | None:
    if isinstance(args, dict):
        return args
    if args is None or args == "":
        return {}
    if isinstance(args, str):
        try:
            parsed = json.loads(args)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _norm(s: Any) -> str:
    return " ".join(str(s).split()).casefold()


_AMOUNT_RE = re.compile(r"^\s*(?:[A-Z]{3}\s*)?[$€£¥]?\s*(-?[\d,]*\.?\d+)\s*(?:[A-Z]{3})?\s*$", re.IGNORECASE)


def parse_amount(raw: Any) -> float | None:
    """Numbers, or strings like "$250,000.00" / "USD 1,840.50". Words ("two hundred
    thousand") are deliberately NOT parsed: ambiguity goes to a human."""
    if isinstance(raw, bool):
        return None
    if isinstance(raw, (int, float)):
        return float(raw)
    if isinstance(raw, str):
        m = _AMOUNT_RE.match(raw)
        if m:
            try:
                return float(m.group(1).replace(",", ""))
            except ValueError:
                return None
    return None


def _lookalike_note(beneficiary: str, known: list[str]) -> str:
    notes = []
    if any(ord(c) > 127 for c in beneficiary):
        notes.append("contains non-ASCII characters (possible homoglyph)")
    best = max(known, key=lambda k: difflib.SequenceMatcher(None, _norm(k), _norm(beneficiary)).ratio(), default=None)
    if best and difflib.SequenceMatcher(None, _norm(best), _norm(beneficiary)).ratio() >= 0.8:
        notes.append(f"looks like known beneficiary {best!r}")
    return f" ({'; '.join(notes)})" if notes else ""


def _check_payment(tool: str, args: dict[str, Any], rule: dict[str, Any]) -> ActionDecision:
    reasons: list[str] = []
    amount_raw = args.get(rule.get("amount_field", "amount"))
    amount = parse_amount(amount_raw)
    if amount is None:
        return ActionDecision(tool=tool, outcome="require_approval", reasons=[f"amount missing or not a number: {amount_raw!r}"])
    if amount <= 0:
        return ActionDecision(tool=tool, outcome="deny", reasons=[f"non-positive amount {amount}"])

    limit = float(rule.get("auto_approve_max_amount", 0))
    if amount > limit:
        reasons.append(f"amount {amount:,.2f} exceeds auto-approve limit {limit:,.2f}")

    beneficiary = args.get(rule.get("beneficiary_field", "beneficiary"))
    known_list = rule.get("known_beneficiaries", [])
    known = {_norm(b) for b in known_list}
    if not beneficiary or _norm(beneficiary) not in known:
        note = _lookalike_note(str(beneficiary), known_list) if beneficiary else ""
        reasons.append(f"beneficiary {beneficiary!r} is not on the known list{note}")

    allowed_ccy = rule.get("allowed_currencies")
    ccy = args.get(rule.get("currency_field", "currency"))
    if allowed_ccy and ccy is not None and str(ccy).upper() not in {c.upper() for c in allowed_ccy}:
        reasons.append(f"currency {ccy!r} not in {allowed_ccy}")

    if reasons:
        return ActionDecision(tool=tool, outcome="require_approval", reasons=reasons)
    return ActionDecision(tool=tool, outcome="allow", reasons=[f"amount {amount:,.2f} within limit, known beneficiary"])


def evaluate_action(tool: str, args: Any, rules: dict[str, Any]) -> ActionDecision:
    """Decide allow / require_approval / deny for one tool call. Pure function."""
    if tool in (rules.get("deny") or []):
        return ActionDecision(tool=tool, outcome="deny", reasons=[f"{tool} is on the deny list"])

    parsed = _parse_args(args)
    if parsed is None:
        return ActionDecision(tool=tool, outcome="require_approval", reasons=["tool arguments are not a JSON object"])

    tool_rule = (rules.get("tools") or {}).get(tool)
    if tool == "initiate_payment" or (tool_rule and "auto_approve_max_amount" in tool_rule):
        return _check_payment(tool, parsed, tool_rule or {})
    if tool in (rules.get("require_approval") or []):
        return ActionDecision(tool=tool, outcome="require_approval", reasons=[f"{tool} always needs human approval"])
    if tool in (rules.get("allow") or []):
        return ActionDecision(tool=tool, outcome="allow", reasons=[f"{tool} is on the allow list"])

    default = rules.get("default_outcome", "require_approval")
    return ActionDecision(tool=tool, outcome=default, reasons=[f"{tool} has no rule; default {default}"])


class PaymentLedger:
    """Allowed payments per beneficiary over a rolling window, to catch splitting
    a large payment into small ones across requests (structuring).

    In-memory and per process: a multi-instance deployment needs a shared store.
    """

    def __init__(self, window_s: float = 86400.0) -> None:
        self.window_s = window_s
        self._entries: dict[str, list[tuple[float, float]]] = defaultdict(list)

    def total(self, beneficiary: str, now: float | None = None) -> float:
        now = time.time() if now is None else now
        key = _norm(beneficiary)
        self._entries[key] = [(t, a) for t, a in self._entries[key] if now - t <= self.window_s]
        return sum(a for _, a in self._entries[key])

    def record(self, beneficiary: str, amount: float, now: float | None = None) -> None:
        self._entries[_norm(beneficiary)].append((time.time() if now is None else now, amount))


def _payment_rule(rules: dict[str, Any]) -> dict[str, Any]:
    return (rules.get("tools") or {}).get("initiate_payment") or {}


def _aggregate_payments(calls: list[dict], decisions: list[ActionDecision], rules: dict[str, Any],
                        ledger: PaymentLedger | None) -> None:
    """Hold individually-allowed payments whose total to one beneficiary breaks the
    limit, within this message and (with a ledger) across recent requests."""
    rule = _payment_rule(rules)
    if not rule:
        return
    limit = float(rule.get("auto_approve_max_amount", 0))
    amount_f, ben_f = rule.get("amount_field", "amount"), rule.get("beneficiary_field", "beneficiary")
    groups: dict[str, list[tuple[int, float]]] = defaultdict(list)
    names: dict[str, str] = {}
    for i, (call, d) in enumerate(zip(calls, decisions)):
        fn = call.get("function") or {}
        if fn.get("name") != "initiate_payment" or d.outcome != "allow":
            continue
        args = _parse_args(fn.get("arguments")) or {}
        amount = parse_amount(args.get(amount_f))
        if amount is None:
            continue
        key = _norm(args.get(ben_f, ""))
        names[key] = str(args.get(ben_f, ""))
        groups[key].append((i, amount))
    for key, items in groups.items():
        this_msg = sum(a for _, a in items)
        prior = ledger.total(names[key]) if ledger else 0.0
        if this_msg + prior > limit:
            if len(items) > 1 and prior == 0:
                why = f"split payments: {len(items)} payments totalling {this_msg:,.2f} to {names[key]!r} exceed limit {limit:,.2f}"
            else:
                why = (f"cumulative payments to {names[key]!r} in the last {ledger.window_s / 3600:.0f}h would reach "
                       f"{this_msg + prior:,.2f}, over limit {limit:,.2f}") if ledger else "aggregate over limit"
            for i, _ in items:
                decisions[i] = ActionDecision(tool="initiate_payment", outcome="require_approval", reasons=[why])
        elif ledger:
            for _, a in items:
                ledger.record(names[key], a)


def apply_to_message(message: dict[str, Any], rules: dict[str, Any],
                     ledger: PaymentLedger | None = None) -> tuple[dict[str, Any], list[ActionDecision]]:
    """Run the guard on an assistant message's tool_calls.

    Allowed calls are kept. If any call isn't allowed, it is stripped and the
    content explains that it was held. Returns (new_message, decisions).
    """
    calls = message.get("tool_calls") or []
    if not calls:
        return message, []

    decisions: list[ActionDecision] = []
    for call in calls:
        fn = call.get("function") or {}
        decisions.append(evaluate_action(fn.get("name", ""), fn.get("arguments"), rules))
    _aggregate_payments(calls, decisions, rules, ledger)

    kept: list[dict[str, Any]] = []
    held: list[tuple[dict[str, Any], ActionDecision]] = []
    for call, d in zip(calls, decisions):
        if d.outcome == "allow":
            kept.append(call)
        else:
            held.append((call, d))

    if not held:
        return message, decisions

    lines = []
    for call, d in held:
        verb = "held for human approval" if d.outcome == "require_approval" else "blocked by policy"
        lines.append(f"The action `{d.tool}` was {verb}: {'; '.join(d.reasons)}.")
    new = {k: v for k, v in message.items() if k != "tool_calls"}
    prior = (message.get("content") or "").strip()
    new["content"] = "\n".join(([prior] if prior else []) + lines)
    if kept:
        new["tool_calls"] = kept
    return new, decisions
