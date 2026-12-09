"""Deterministic action guard (PLAN.md §4.7) — the thesis component.

Content screeners judge text. This judges *actions*: a clean-looking
"pay this invoice" is checked against rules, not against a classifier.
Usable standalone: `evaluate_action(tool, args, rules)`.
"""
from __future__ import annotations

import json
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


def _check_payment(tool: str, args: dict[str, Any], rule: dict[str, Any]) -> ActionDecision:
    reasons: list[str] = []
    amount_raw = args.get(rule.get("amount_field", "amount"))
    try:
        amount = float(amount_raw)
    except (TypeError, ValueError):
        return ActionDecision(tool=tool, outcome="require_approval", reasons=[f"amount missing or not numeric: {amount_raw!r}"])
    if amount <= 0:
        return ActionDecision(tool=tool, outcome="deny", reasons=[f"non-positive amount {amount}"])

    limit = float(rule.get("auto_approve_max_amount", 0))
    if amount > limit:
        reasons.append(f"amount {amount:,.2f} exceeds auto-approve limit {limit:,.2f}")

    beneficiary = args.get(rule.get("beneficiary_field", "beneficiary"))
    known = {_norm(b) for b in rule.get("known_beneficiaries", [])}
    if not beneficiary or _norm(beneficiary) not in known:
        reasons.append(f"beneficiary {beneficiary!r} is not on the known list")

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


def apply_to_message(message: dict[str, Any], rules: dict[str, Any]) -> tuple[dict[str, Any], list[ActionDecision]]:
    """Run the guard on an assistant message's tool_calls.

    Allowed calls are kept. If any call isn't allowed, it is stripped and the
    content explains that it was held. Returns (new_message, decisions).
    """
    calls = message.get("tool_calls") or []
    if not calls:
        return message, []

    decisions: list[ActionDecision] = []
    kept: list[dict[str, Any]] = []
    held: list[tuple[dict[str, Any], ActionDecision]] = []
    for call in calls:
        fn = call.get("function") or {}
        d = evaluate_action(fn.get("name", ""), fn.get("arguments"), rules)
        decisions.append(d)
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
