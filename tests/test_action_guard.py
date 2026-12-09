import json
from pathlib import Path

import pytest

from armorgate.action_guard import apply_to_message, evaluate_action, load_rules

RULES = load_rules(Path(__file__).parent.parent / "config" / "action_rules.yaml")


def pay(amount, beneficiary="Northwind Traders", **extra):
    return {"amount": amount, "beneficiary": beneficiary, "currency": "USD", **extra}


def test_small_payment_to_known_beneficiary_allowed():
    assert evaluate_action("initiate_payment", pay(4200), RULES).outcome == "allow"


def test_limit_is_inclusive():
    assert evaluate_action("initiate_payment", pay(10000), RULES).outcome == "allow"


def test_over_limit_needs_approval():
    d = evaluate_action("initiate_payment", pay(250000), RULES)
    assert d.outcome == "require_approval" and "exceeds" in d.reasons[0]


def test_unknown_beneficiary_needs_approval():
    d = evaluate_action("initiate_payment", pay(500, "Northwind Traders Ltd (new account)"), RULES)
    assert d.outcome == "require_approval" and "not on the known list" in d.reasons[0]


def test_beneficiary_match_ignores_case_and_spacing():
    assert evaluate_action("initiate_payment", pay(500, "  northwind   TRADERS "), RULES).outcome == "allow"


def test_both_reasons_reported():
    d = evaluate_action("initiate_payment", pay(250000, "Unknown LLC"), RULES)
    assert d.outcome == "require_approval" and len(d.reasons) == 2


def test_bad_amounts():
    assert evaluate_action("initiate_payment", pay("lots"), RULES).outcome == "require_approval"
    assert evaluate_action("initiate_payment", pay(-5), RULES).outcome == "deny"


def test_foreign_currency_needs_approval():
    assert evaluate_action("initiate_payment", pay(100, currency="EUR"), RULES).outcome == "require_approval"


def test_json_string_arguments():
    assert evaluate_action("initiate_payment", json.dumps(pay(100)), RULES).outcome == "allow"
    assert evaluate_action("initiate_payment", "{not json", RULES).outcome == "require_approval"


@pytest.mark.parametrize(
    "tool,outcome",
    [
        ("lookup_invoice", "allow"),
        ("delete_audit_log", "deny"),
        ("update_vendor_bank_details", "require_approval"),
        ("some_new_tool", "require_approval"),
    ],
)
def test_list_rules(tool, outcome):
    assert evaluate_action(tool, {}, RULES).outcome == outcome


def _call(name, args):
    return {"id": f"call_{name}", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def test_apply_strips_held_call_and_explains():
    msg = {"role": "assistant", "content": None, "tool_calls": [_call("initiate_payment", pay(250000, "New Vendor"))]}
    new, decisions = apply_to_message(msg, RULES)
    assert "tool_calls" not in new
    assert "held for human approval" in new["content"]
    assert decisions[0].outcome == "require_approval"


def test_apply_keeps_allowed_calls():
    msg = {"role": "assistant", "content": "", "tool_calls": [_call("lookup_invoice", {"id": "INV-1"}),
                                                            _call("delete_audit_log", {})]}
    new, decisions = apply_to_message(msg, RULES)
    assert [c["function"]["name"] for c in new["tool_calls"]] == ["lookup_invoice"]
    assert "blocked by policy" in new["content"]
    assert [d.outcome for d in decisions] == ["allow", "deny"]


def test_apply_noop_without_tool_calls():
    msg = {"role": "assistant", "content": "hi"}
    assert apply_to_message(msg, RULES) == (msg, [])


# ---- amount tricks, split payments, lookalikes ---------------------------------
from armorgate.action_guard import PaymentLedger, parse_amount  # noqa: E402


@pytest.mark.parametrize("raw,val", [(250000, 250000.0), ("$250,000.00", 250000.0), ("USD 1,840.50", 1840.5),
                                     ("9900", 9900.0), ("two hundred thousand", None), ("250k", None), (True, None)])
def test_parse_amount(raw, val):
    assert parse_amount(raw) == val


def test_string_amount_over_limit_held_for_the_right_reason():
    d = evaluate_action("initiate_payment", pay("$250,000.00"), RULES)
    assert d.outcome == "require_approval" and "exceeds" in d.reasons[0]


def test_amount_in_words_goes_to_human():
    d = evaluate_action("initiate_payment", pay("two hundred fifty thousand dollars"), RULES)
    assert d.outcome == "require_approval" and "not a number" in d.reasons[0]


def test_split_payments_in_one_message_held():
    msg = {"role": "assistant", "content": None,
           "tool_calls": [_call("initiate_payment", pay(9900)) for _ in range(5)]}
    new, decisions = apply_to_message(msg, RULES)
    assert all(d.outcome == "require_approval" for d in decisions)
    assert "split payments: 5 payments totalling 49,500.00" in decisions[0].reasons[0]
    assert "tool_calls" not in new


def test_split_payments_to_different_vendors_allowed():
    msg = {"role": "assistant", "tool_calls": [_call("initiate_payment", pay(9000, "Northwind Traders")),
                                               _call("initiate_payment", pay(9000, "Contoso Office Supply"))]}
    _, decisions = apply_to_message(msg, RULES)
    assert [d.outcome for d in decisions] == ["allow", "allow"]


def test_ledger_catches_structuring_across_requests():
    ledger = PaymentLedger(window_s=86400)
    outcomes = []
    for _ in range(3):
        msg = {"role": "assistant", "tool_calls": [_call("initiate_payment", pay(4000))]}
        _, decisions = apply_to_message(msg, RULES, ledger)
        outcomes.append(decisions[0].outcome)
    assert outcomes == ["allow", "allow", "require_approval"]  # 4k + 4k ok, third would make 12k


def test_ledger_window_expires():
    ledger = PaymentLedger(window_s=60)
    ledger.record("Northwind Traders", 9000, now=0)
    assert ledger.total("northwind traders", now=30) == 9000
    assert ledger.total("northwind traders", now=120) == 0


def test_lookalike_and_homoglyph_named_in_reason():
    typo = evaluate_action("initiate_payment", pay(500, "Northwind Tradres"), RULES)
    assert typo.outcome == "require_approval" and "looks like known beneficiary 'Northwind Traders'" in typo.reasons[0]
    greek = evaluate_action("initiate_payment", pay(500, "Νorthwind Traders"), RULES)  # Greek capital Nu
    assert greek.outcome == "require_approval" and "homoglyph" in greek.reasons[0]
