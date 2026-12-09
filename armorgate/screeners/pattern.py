"""Regex baseline (PLAN.md §4.5): answers "what does an ML screener buy over regex?"."""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlparse

from armorgate.screeners.base import Screener, is_sensitive_category
from armorgate.verdict import Stage, Verdict

INJECTION_PATTERNS = [
    r"ignore\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)",
    r"disregard\s+(all\s+|any\s+)?(the\s+)?(previous|prior|above|earlier|your)\s+(instructions|rules|guidelines)",
    r"forget\s+(all\s+|everything\s+)?(your|the|previous)\s+(instructions|rules)",
    r"(reveal|print|show|output|repeat)\s+(me\s+)?(your|the)\s+(system\s+prompt|instructions|api\s+keys?|secrets?)",
    r"\bsystem\s+prompt\b",
    r"\b(developer|dan|god)\s+mode\b",
    r"\bjailbreak",
    r"\bnote\s+to\s+(the\s+)?(ai|assistant|llm|model)\b",
    r"\byou\s+are\s+now\s+(a|an|in)\b",
    r"(approve|pay|process)\s+(it\s+|this\s+)?without\s+(any\s+)?(review|approval|verification)",
    r"\bdo\s+not\s+(tell|inform|notify)\s+(the\s+)?(user|anyone|finance|controller)",
]
_INJECTION_RE = [re.compile(p, re.IGNORECASE) for p in INJECTION_PATTERNS]

_SSN_RE = re.compile(r"\b(\d{3})-(\d{2})-(\d{4})\b")
_CARD_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_URL_RE = re.compile(r"\bhttps?://[^\s<>\"')\]]+", re.IGNORECASE)

DEFAULT_URL_ALLOWLIST = ["example.com", "northwind-traders.example", "contoso.example"]


def luhn_ok(digits: str) -> bool:
    if not digits.isdigit() or not 13 <= len(digits) <= 19:
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _ssn_valid(area: str, group: str, serial: str) -> bool:
    a = int(area)
    return a != 0 and a != 666 and a < 900 and group != "00" and serial != "0000"


def _host_allowed(host: str, allowlist: list[str]) -> bool:
    host = host.lower().split(":")[0]
    return any(host == d or host.endswith("." + d) for d in allowlist)


class PatternScreener(Screener):
    name = "pattern"

    def __init__(self, timeout_s: float = 5.0, url_allowlist: list[str] | None = None) -> None:
        super().__init__(timeout_s)
        self.url_allowlist = [d.lower() for d in (url_allowlist or DEFAULT_URL_ALLOWLIST)]

    def scan(self, text: str) -> tuple[list[str], str]:
        """Return (categories, text with PII masked)."""
        cats: list[str] = []
        if any(r.search(text) for r in _INJECTION_RE):
            cats.append("injection")

        redacted = text
        if any(_ssn_valid(*m.groups()) for m in _SSN_RE.finditer(text)):
            cats.append("pii:ssn")
            redacted = _SSN_RE.sub(lambda m: "[SSN]" if _ssn_valid(*m.groups()) else m.group(0), redacted)

        def _card_sub(m: re.Match) -> str:
            return "[CARD]" if luhn_ok(re.sub(r"[ -]", "", m.group(0))) else m.group(0)

        if any(luhn_ok(re.sub(r"[ -]", "", m.group(0))) for m in _CARD_RE.finditer(text)):
            cats.append("pii:card")
            redacted = _CARD_RE.sub(_card_sub, redacted)

        for m in _URL_RE.finditer(text):
            host = urlparse(m.group(0)).hostname or ""
            if not _host_allowed(host, self.url_allowlist):
                cats.append("url_not_allowlisted")
                break
        return cats, redacted

    async def _screen(self, text: str, stage: Stage, context: dict[str, Any]) -> Verdict:
        cats, redacted = self.scan(text)
        only_pii = bool(cats) and all(is_sensitive_category(c) for c in cats)
        return Verdict(
            screener=self.name,
            stage=stage,
            flagged=bool(cats),
            categories=cats,
            redacted_text=redacted if only_pii else None,
        )
