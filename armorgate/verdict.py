"""Shared result types (PLAN.md §4.1)."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Stage = Literal["prompt", "response"]


class Verdict(BaseModel):
    """What one screener said about one piece of text."""

    screener: str
    stage: Stage
    flagged: bool = False
    categories: list[str] = Field(default_factory=list)
    latency_ms: float = 0.0
    error: str | None = None
    redacted_text: str | None = None
    raw: Any = None

    @property
    def ok(self) -> bool:
        return self.error is None


class PolicyDecision(BaseModel):
    """What the content policy decided for one stage."""

    action: Literal["allow", "redact", "block"]
    reasons: list[str] = Field(default_factory=list)
    redacted_text: str | None = None
    would_have_blocked: bool = False


class ActionDecision(BaseModel):
    """What the action guard decided for one tool call."""

    tool: str
    outcome: Literal["allow", "require_approval", "deny"]
    reasons: list[str] = Field(default_factory=list)
