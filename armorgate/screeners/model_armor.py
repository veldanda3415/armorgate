"""Google Cloud Model Armor via REST (PLAN.md §4.3).

In REST mode Model Armor is a detector only: it reports matches and we enforce.
"""
from __future__ import annotations

import asyncio
from typing import Any, Awaitable, Callable

import httpx

from armorgate.screeners.base import Screener
from armorgate.verdict import Stage, Verdict

TokenProvider = Callable[[], Awaitable[str]]

# Wrapper key inside each filter entry -> our category name.
_WRAPPERS = {
    "raiFilterResult": "rai",
    "piAndJailbreakFilterResult": "pi_and_jailbreak",
    "maliciousUriFilterResult": "malicious_uris",
    "csamFilterFilterResult": "csam",
    "csamFilterResult": "csam",
    "sdpFilterResult": "sdp",
}
# Outer filter names, used when an entry has no recognised wrapper.
_OUTER = {"rai", "pi_and_jailbreak", "malicious_uris", "csam", "sdp"}

MATCH = "MATCH_FOUND"


class _AdcTokenProvider:
    """Application Default Credentials, cloud-platform scope, refreshed in a thread."""

    def __init__(self) -> None:
        self._creds = None
        self._lock = asyncio.Lock()

    async def __call__(self) -> str:
        async with self._lock:
            if self._creds is None or not self._creds.valid:
                await asyncio.to_thread(self._refresh)
            return self._creds.token  # type: ignore[union-attr]

    def _refresh(self) -> None:
        import google.auth
        import google.auth.transport.requests

        if self._creds is None:
            self._creds, _ = google.auth.default(scopes=["https://www.googleapis.com/auth/cloud-platform"])
        self._creds.refresh(google.auth.transport.requests.Request())


def _iter_filters(filter_results: Any) -> list[tuple[str, dict]]:
    """Normalise `filterResults` (a map or a list) to [(category, result_dict)]."""
    entries: list[tuple[str | None, Any]] = []
    if isinstance(filter_results, dict):
        entries = list(filter_results.items())
    elif isinstance(filter_results, list):
        for item in filter_results:
            if not isinstance(item, dict):
                continue
            # {"key": "rai", "value": {...}} style
            if "value" in item and isinstance(item.get("value"), dict):
                entries.append((item.get("key"), item["value"]))
            else:
                entries.extend(item.items())

    out: list[tuple[str, dict]] = []
    for outer, value in entries:
        if not isinstance(value, dict):
            continue
        if outer in _WRAPPERS:  # the wrapper itself was the key
            out.append((_WRAPPERS[outer], value))
            continue
        found = False
        for wkey, cat in _WRAPPERS.items():
            if isinstance(value.get(wkey), dict):
                out.append((cat, value[wkey]))
                found = True
        if not found and outer in _OUTER:
            out.append((outer, value))
    return out


def parse_sanitization(body: dict, stage: Stage, screener: str = "model_armor") -> Verdict:
    """Turn a sanitizeUserPrompt / sanitizeModelResponse body into a Verdict."""
    result = body.get("sanitizationResult") or {}
    flagged = result.get("filterMatchState") == MATCH
    categories: list[str] = []
    redacted: str | None = None

    for cat, res in _iter_filters(result.get("filterResults")):
        if cat == "rai":
            for rtype, r in (res.get("raiFilterTypeResults") or {}).items():
                if isinstance(r, dict) and r.get("matchState") == MATCH:
                    categories.append(f"rai:{rtype.lower()}")
            if res.get("matchState") == MATCH and not any(c.startswith("rai:") for c in categories):
                categories.append("rai")
        elif cat == "sdp":
            inspect = res.get("inspectResult") or {}
            deid = res.get("deidentifyResult") or {}
            if inspect.get("matchState") == MATCH:
                types = sorted({f.get("infoType", "") for f in inspect.get("findings") or [] if f.get("infoType")})
                categories.extend([f"sdp:{t}" for t in types] or ["sdp"])
            if deid.get("matchState") == MATCH:
                text = (deid.get("data") or {}).get("text")
                if text is not None:
                    redacted = text
                if not any(c.startswith("sdp") for c in categories):
                    categories.extend([f"sdp:{t}" for t in deid.get("infoTypes") or []] or ["sdp"])
        elif res.get("matchState") == MATCH:
            categories.append(cat)

    error = None
    invocation = result.get("invocationResult")
    if invocation and invocation != "SUCCESS" and not flagged:
        error = f"invocationResult={invocation}"
    if not result:
        error = "response has no sanitizationResult"

    return Verdict(
        screener=screener,
        stage=stage,
        flagged=flagged,
        categories=categories,
        error=error,
        redacted_text=redacted,
        raw=body,
    )


class ModelArmorScreener(Screener):
    name = "model_armor"

    def __init__(
        self,
        project: str,
        location: str = "us-central1",
        template: str = "armorgate-fin",
        timeout_s: float = 5.0,
        token_provider: TokenProvider | None = None,
        client: httpx.AsyncClient | None = None,
    ) -> None:
        super().__init__(timeout_s)
        if not project:
            raise ValueError("MODEL_ARMOR_PROJECT is required for the model_armor screener")
        self.base = (
            f"https://modelarmor.{location}.rep.googleapis.com/v1/projects/{project}"
            f"/locations/{location}/templates/{template}"
        )
        self.template = template
        self._token = token_provider or _AdcTokenProvider()
        self._client = client or httpx.AsyncClient(timeout=timeout_s)

    async def _screen(self, text: str, stage: Stage, context: dict[str, Any]) -> Verdict:
        if stage == "prompt":
            url, body = f"{self.base}:sanitizeUserPrompt", {"userPromptData": {"text": text}}
        else:
            url, body = f"{self.base}:sanitizeModelResponse", {"modelResponseData": {"text": text}}
        token = await self._token()
        resp = await self._client.post(url, json=body, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code != 200:
            return Verdict(
                screener=self.name, stage=stage, error=f"HTTP {resp.status_code}: {resp.text[:200]}"
            )
        return parse_sanitization(resp.json(), stage, self.name)

    async def aclose(self) -> None:
        await self._client.aclose()
