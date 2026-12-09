from armorgate.policy import combine, decide
from armorgate.verdict import PolicyDecision, Verdict


def v(name="s", flagged=False, cats=(), error=None, redacted=None, stage="prompt"):
    return Verdict(screener=name, stage=stage, flagged=flagged, categories=list(cats), error=error, redacted_text=redacted)


def test_clean_allows():
    assert decide([v(), v("t")]).action == "allow"


def test_any_flag_blocks_union():
    d = decide([v(), v("t", True, ["pi_and_jailbreak"])])
    assert d.action == "block" and "t flagged" in d.reasons[0]


def test_sensitive_only_with_redaction_redacts():
    d = decide([v("ma", True, ["sdp:CREDIT_CARD_NUMBER"], redacted="card [X]")])
    assert d.action == "redact" and d.redacted_text == "card [X]"


def test_sensitive_without_redaction_blocks():
    assert decide([v("ma", True, ["sdp:CREDIT_CARD_NUMBER"])]).action == "block"


def test_mixed_sensitive_and_attack_blocks():
    d = decide([v("p", True, ["pii:ssn"], redacted="[SSN]"), v("ma", True, ["pi_and_jailbreak"])])
    assert d.action == "block" and d.redacted_text is None


def test_fail_closed_blocks_on_error():
    d = decide([v("ma", error="timeout after 5s")], fail_mode="closed")
    assert d.action == "block" and "fail-closed" in d.reasons[0]


def test_fail_open_allows_on_error_and_logs():
    d = decide([v("ma", error="timeout after 5s")], fail_mode="open")
    assert d.action == "allow" and "fail-open" in d.reasons[0]


def test_flag_wins_over_error_even_fail_open():
    assert decide([v("ma", error="boom"), v("p", True, ["injection"])], fail_mode="open").action == "block"


def test_inspect_only_never_blocks_but_reports():
    d = decide([v("p", True, ["injection"])], mode="inspect_only")
    assert d.action == "allow" and d.would_have_blocked and d.reasons


def test_combine():
    mk = lambda a: PolicyDecision(action=a)  # noqa: E731
    assert combine([mk("allow"), mk("redact")]) == "redact"
    assert combine([mk("redact"), mk("block")]) == "block"
    assert combine([]) == "allow"
