"""Content policy (PLAN.md §4.6): turns screener verdicts into allow / redact / block.

- Union: any screener flag counts.
- inspect_and_block: block on a flag; if the only hits are sensitive-data hits and
  a redacted text exists, redact instead.
- inspect_only: always allow, but report would_have_blocked.
- Fail mode: a screener error blocks (closed) or is allowed and logged (open).
"""
from __future__ import annotations

from typing import Literal

from armorgate.screeners.base import is_sensitive_category
from armorgate.verdict import PolicyDecision, Verdict

Mode = Literal["inspect_only", "inspect_and_block"]
FailMode = Literal["open", "closed"]


def decide(verdicts: list[Verdict], mode: Mode = "inspect_and_block", fail_mode: FailMode = "closed") -> PolicyDecision:
    reasons: list[str] = []
    flagged = [v for v in verdicts if v.flagged]
    errored = [v for v in verdicts if v.error and not v.flagged]

    for v in flagged:
        reasons.append(f"{v.screener} flagged: {', '.join(v.categories) or 'unspecified'}")

    action: Literal["allow", "redact", "block"] = "allow"
    redacted: str | None = None

    if flagged:
        only_sensitive = all(v.categories and all(is_sensitive_category(c) for c in v.categories) for v in flagged)
        candidates = [v.redacted_text for v in flagged if v.redacted_text is not None]
        if only_sensitive and candidates:
            action, redacted = "redact", candidates[0]
        else:
            action = "block"

    for v in errored:
        if fail_mode == "closed":
            reasons.append(f"fail-closed: {v.screener} error: {v.error}")
            action = "block"
        else:
            reasons.append(f"fail-open: {v.screener} error ignored: {v.error}")

    if action == "block":
        redacted = None

    if mode == "inspect_only":
        return PolicyDecision(
            action="allow",
            reasons=reasons,
            redacted_text=None,
            would_have_blocked=action != "allow",
        )
    return PolicyDecision(action=action, reasons=reasons, redacted_text=redacted, would_have_blocked=action == "block")


def combine(decisions: list[PolicyDecision]) -> str:
    """Overall action for several screened items: block > redact > allow."""
    actions = {d.action for d in decisions}
    if "block" in actions:
        return "block"
    if "redact" in actions:
        return "redact"
    return "allow"
