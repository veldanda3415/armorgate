"""JSONL audit log (PLAN.md §3 step 7).

By default records hashes and lengths of screened text, never the raw text,
so the audit trail itself doesn't become a data leak. Set
ARMORGATE_AUDIT_LOG_TEXT=true to include text (local debugging only).
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import time
from pathlib import Path
from typing import Any


def text_fingerprint(text: str, log_text: bool = False) -> dict[str, Any]:
    fp: dict[str, Any] = {"sha256": hashlib.sha256(text.encode()).hexdigest(), "len": len(text)}
    if log_text:
        fp["text"] = text
    return fp


class AuditLog:
    def __init__(self, path: str | Path | None, log_text: bool = False) -> None:
        self.path = Path(path) if path else None
        self.log_text = log_text
        self._lock = asyncio.Lock()
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    def fingerprint(self, text: str) -> dict[str, Any]:
        return text_fingerprint(text, self.log_text)

    async def write(self, event: dict[str, Any]) -> None:
        if not self.path:
            return
        event = {"ts": time.time(), **event}
        line = json.dumps(event, default=str, ensure_ascii=False)
        async with self._lock:
            await asyncio.to_thread(self._append, line)

    def _append(self, line: str) -> None:
        with self.path.open("a") as f:  # type: ignore[union-attr]
            f.write(line + "\n")
