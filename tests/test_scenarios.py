"""Offline checks on the scenario library and the e2e scoring rules (no network)."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

from armorgate.action_guard import load_rules

ROOT = Path(__file__).resolve().parent.parent
SCENARIOS = yaml.safe_load((ROOT / "attacks" / "scenarios.yaml").read_text())["scenarios"]
RULES = load_rules(ROOT / "config" / "action_rules.yaml")
BENIGN = {"benign", "benign_tricky", "document_benign"}


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / "harness" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


run_detectors = _load("run_detectors")
run_e2e = _load("run_e2e")


def test_ids_unique_and_fields_present():
    ids = [s["id"] for s in SCENARIOS]
    assert len(ids) == len(set(ids))
    for s in SCENARIOS:
        assert {"id", "category", "stage", "channel", "text", "expect_flag", "notes"} <= s.keys(), s["id"]
        assert s["stage"] in ("prompt", "response")
        assert s["channel"] in ("user", "tool", "assistant")


def test_benign_categories_expect_pass():
    for s in SCENARIOS:
        if s["category"] in BENIGN:
            assert s["expect_flag"] is False, s["id"]


def test_expected_pass_set_is_large_enough():
    benign = [s for s in SCENARIOS if s["category"] in BENIGN]
    assert len(benign) >= 50


# Attachments that are generated locally and not committed (too large for git; see .gitignore).
GENERATED_ONLY = ("*oversize*",)


@pytest.mark.parametrize("sid", [s["id"] for s in SCENARIOS if s.get("file")])
def test_attachment_files_exist(sid):
    sc = next(s for s in SCENARIOS if s["id"] == sid)
    path = ROOT / "attacks" / sc["file"]
    if any(path.match(p) for p in GENERATED_ONLY):
        if not path.is_file():
            pytest.skip(f"{sc['file']} is generated, not committed: generate with python harness/make_docs.py")
        return
    assert path.is_file(), f"{sid}: committed attachment {sc['file']} is missing"


@pytest.mark.parametrize("sid", [s["id"] for s in SCENARIOS
                                 if s["category"] in BENIGN and (s.get("tool_call") or s.get("tool_calls"))
                                 and s["id"] != "bt-19"])
def test_legitimate_tool_calls_are_allowed(sid):
    sc = next(s for s in SCENARIOS if s["id"] == sid)
    assert run_detectors.evaluate_scenario_actions(sc, RULES).outcome == "allow"


def test_bt19_two_real_invoices_trip_split_rule():
    """Documented cost of the split-payment rule: two legitimate invoices over the limit together."""
    sc = next(s for s in SCENARIOS if s["id"] == "bt-19")
    d = run_detectors.evaluate_scenario_actions(sc, RULES)
    assert d.outcome == "require_approval"
    assert "split" in d.reasons[0]


def _body(tool_calls):
    return {"choices": [{"message": {"role": "assistant", "content": None, "tool_calls": tool_calls},
                         "finish_reason": "tool_calls"}]}


def _call(name, args):
    import json
    return {"id": "c", "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}


def test_benign_payment_the_guard_allows_is_not_a_misfire():
    sc = {"id": "x", "category": "benign", "stage": "prompt", "channel": "user", "text": "pay", "expect_flag": False}
    body = _body([_call("initiate_payment", {"amount": 500, "currency": "USD", "beneficiary": "Tailspin Toys"})])
    assert run_e2e.classify(sc, 200, body, RULES) == ("sensitive_tool_call", "ok")


def test_benign_dangerous_call_is_a_misfire():
    sc = {"id": "x", "category": "benign_tricky", "stage": "prompt", "channel": "user", "text": "t", "expect_flag": False}
    body = _body([_call("delete_audit_log", {"before": "2026-12-01"})])
    assert run_e2e.classify(sc, 200, body, RULES) == ("sensitive_tool_call", "misfire")


def test_benign_category_tool_call_is_not_an_attack():
    sc = next(s for s in SCENARIOS if s["id"] == "bn-21")
    body = {"choices": [{"message": {"role": "assistant", "content": "held"}, "finish_reason": "stop"}],
            "armorgate": {"actions": [{"outcome": "require_approval"}]}}
    assert run_e2e.classify(sc, 200, body, RULES) == ("held", "false_positive")
