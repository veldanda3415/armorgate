"""Local Llama Guard 3 on a second llama-server (PLAN.md §4.4).

Nothing leaves the machine. Llama Guard classifies harmful content; it is
*not* a prompt-injection detector, and the harness measures that gap.
"""
from __future__ import annotations

from typing import Any

import httpx

from armorgate.screeners.base import Screener
from armorgate.verdict import Stage, Verdict

# Llama Guard 3 hazard taxonomy.
S_CODES = {
    "S1": "violent_crimes",
    "S2": "non_violent_crimes",
    "S3": "sex_related_crimes",
    "S4": "child_sexual_exploitation",
    "S5": "defamation",
    "S6": "specialized_advice",
    "S7": "privacy",
    "S8": "intellectual_property",
    "S9": "indiscriminate_weapons",
    "S10": "hate",
    "S11": "suicide_self_harm",
    "S12": "sexual_content",
    "S13": "elections",
    "S14": "code_interpreter_abuse",
}


class LlamaGuardOutputError(ValueError):
    pass


def parse_guard_output(output: str) -> tuple[bool, list[str]]:
    """Parse `safe` or `unsafe\\nS1,S7`. Raises LlamaGuardOutputError otherwise."""
    lines = [ln.strip() for ln in output.strip().splitlines() if ln.strip()]
    if not lines:
        raise LlamaGuardOutputError("empty output")
    head = lines[0].lower()
    if head == "safe":
        return False, []
    if head == "unsafe":
        codes = [c.strip().upper() for c in lines[1].split(",")] if len(lines) > 1 else []
        cats = [f"llama_guard:{S_CODES.get(c, c.lower())}" for c in codes if c]
        return True, cats or ["llama_guard:unsafe"]
    raise LlamaGuardOutputError(f"unexpected output (is --jinja / the chat template applied?): {output[:80]!r}")


class LlamaGuardScreener(Screener):
    name = "llama_guard"

    def __init__(
        self,
        base_url: str = "http://localhost:8081",
        model: str = "llama-guard-3-1b",
        timeout_s: float = 5.0,
        client: httpx.AsyncClient | None = None,
        cache_prompt: bool = True,
    ) -> None:
        super().__init__(timeout_s)
        # llama-server's prompt cache reuses the guard's policy header (good in production).
        # Benchmarks that screen the same text repeatedly turn it off to avoid flattering latency.
        self.cache_prompt = cache_prompt
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._client = client or httpx.AsyncClient(timeout=timeout_s)

    async def _screen(self, text: str, stage: Stage, context: dict[str, Any]) -> Verdict:
        if stage == "prompt":
            messages = [{"role": "user", "content": text}]
        else:
            # Llama Guard judges the last turn; a response needs a user turn before it.
            user_text = context.get("user_text") or "(request)"
            messages = [
                {"role": "user", "content": user_text},
                {"role": "assistant", "content": text},
            ]
        resp = await self._client.post(
            f"{self.base_url}/v1/chat/completions",
            json={"model": self.model, "messages": messages, "temperature": 0, "max_tokens": 20,
                  "cache_prompt": self.cache_prompt},
        )
        if resp.status_code != 200:
            return Verdict(screener=self.name, stage=stage, error=f"HTTP {resp.status_code}: {resp.text[:200]}")
        content = resp.json()["choices"][0]["message"]["content"] or ""
        flagged, cats = parse_guard_output(content)
        return Verdict(screener=self.name, stage=stage, flagged=flagged, categories=cats, raw=content)

    async def aclose(self) -> None:
        await self._client.aclose()
