"""Screener interface (PLAN.md §4.2).

`screen()` never raises. Any error, including a timeout, comes back as
`Verdict.error` so the policy layer decides what an outage means.
"""
from __future__ import annotations

import asyncio
import time
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

from armorgate.verdict import Stage, Verdict

if TYPE_CHECKING:
    from armorgate.documents import Document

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

    async def screen_document(self, doc: "Document", stage: Stage, context: dict[str, Any] | None = None) -> Verdict:
        """Screen an attachment. Never raises.

        Default: extract text locally (PDF text / image OCR) and screen that.
        Screeners that accept raw bytes (Model Armor) override this.
        """
        start = time.perf_counter()
        try:
            text = await asyncio.wait_for(asyncio.to_thread(doc.text), max(self.timeout_s, 30))
        except Exception as exc:  # noqa: BLE001
            text, doc.extract_error = None, f"{type(exc).__name__}: {exc}"
        if text is None:
            reason = doc.extract_error or f"no local text extraction for {doc.kind}"
            return Verdict(screener=self.name, stage=stage, error=f"cannot read {doc.kind}: {reason}",
                           latency_ms=round((time.perf_counter() - start) * 1000, 2))
        verdict = await self.screen(text, stage, context)
        verdict.latency_ms = round((time.perf_counter() - start) * 1000, 2)
        verdict.raw = {"via": f"local {doc.kind} text extraction", "screener_raw": verdict.raw}
        return verdict

    async def aclose(self) -> None:  # pragma: no cover - default no-op
        return None
