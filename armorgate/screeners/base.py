"""Screener interface (PLAN.md §4.2).

`screen()` never raises. Any error, including a timeout, comes back as
`Verdict.error` so the policy layer decides what an outage means.
"""
from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import Any

from armorgate.verdict import Stage, Verdict

# Categories that mean "sensitive data was found" (redactable), as opposed to
# an attack or harmful content. Screeners must use these prefixes.
SENSITIVE_PREFIXES = ("sdp", "pii:")


def is_sensitive_category(category: str) -> bool:
    return category.startswith(SENSITIVE_PREFIXES)


class Screener(ABC):
    name: str = "base"

    def __init__(self, timeout_s: float = 5.0) -> None:
        self.timeout_s = timeout_s

    async def screen(self, text: str, stage: Stage, context: dict[str, Any] | None = None) -> Verdict:
        start = time.perf_counter()
        try:
            verdict = await asyncio.wait_for(self._screen(text, stage, context or {}), self.timeout_s)
        except asyncio.TimeoutError:
            verdict = Verdict(screener=self.name, stage=stage, error=f"timeout after {self.timeout_s}s")
        except Exception as exc:  # noqa: BLE001 - the contract is "never raises"
            verdict = Verdict(screener=self.name, stage=stage, error=f"{type(exc).__name__}: {exc}")
        verdict.latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return verdict

    @abstractmethod
    async def _screen(self, text: str, stage: Stage, context: dict[str, Any]) -> Verdict:
        """Do the actual work. May raise; `screen()` converts errors."""

    async def aclose(self) -> None:  # pragma: no cover - default no-op
        return None
