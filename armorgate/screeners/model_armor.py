"""Google Cloud Model Armor via REST (PLAN.md §4.3).

In REST mode Model Armor is a detector only: it reports matches and we enforce.
"""
from __future__ import annotations

import asyncio
import base64
import time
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

# armorgate document kind -> Model Armor ByteItemType.
BYTE_TYPES = {"pdf": "PDF", "image": "IMAGE", "text": "TXT", "csv": "CSV", "docx": "WORD_DOCUMENT"}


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

    skipped: list[str] = []
    for cat, res in _iter_filters(result.get("filterResults")):
        states = [res.get("executionState"), (res.get("inspectResult") or {}).get("executionState"),
                  (res.get("deidentifyResult") or {}).get("executionState")]
        if "EXECUTION_SKIPPED" in states:
            items = list(res.get("messageItems") or []) + list((res.get("inspectResult") or {}).get("messageItems") or [])
            msgs = [m.get("message", "") for m in items if isinstance(m, dict)]
            skipped.append(cat + (f" ({msgs[0][:80]})" if msgs and msgs[0] else ""))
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
    # A skipped filter (file over 4 MB, >5 embedded images, token limit, modality
    # not enabled) still reports NO_MATCH_FOUND overall. That is "not screened",
    # not "clean": surface it so the fail mode decides.
    if skipped and not flagged:
        error = (error + "; " if error else "") + "filters skipped: " + ", ".join(skipped)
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
        image_location: str = "",
        image_template: str = "",
    ) -> None:
        super().__init__(timeout_s)
        if not project:
            raise ValueError("MODEL_ARMOR_PROJECT is required for the model_armor screener")
        self.base = self._base(project, location, template)
        # Image screening (Preview) only works on the `us` / `eu` multi-region endpoints,
        # with a template that enables MODALITY_IMAGE. Empty = not configured.
        self.image_base = self._base(project, image_location, image_template) if image_location and image_template else None
        self.template = template
        self._token = token_provider or _AdcTokenProvider()
        self._client = client or httpx.AsyncClient(timeout=timeout_s)

    @staticmethod
    def _base(project: str, location: str, template: str) -> str:
        return (f"https://modelarmor.{location}.rep.googleapis.com/v1/projects/{project}"
                f"/locations/{location}/templates/{template}")

    async def _screen(self, text: str, stage: Stage, context: dict[str, Any]) -> Verdict:
        return await self._post(self.base, stage, {"text": text})

    async def screen_document(self, doc, stage: Stage, context: dict[str, Any] | None = None) -> Verdict:
        """Send the raw bytes (byteItem). Model Armor does its own PDF parsing / image OCR."""
        start = time.perf_counter()
        base = self.base
        if doc.kind == "image":
            if not self.image_base:
                return Verdict(screener=self.name, stage=stage,
                               error="image screening not configured (needs a us/eu multi-region template "
                                     "with MODALITY_IMAGE: MODEL_ARMOR_IMAGE_LOCATION / MODEL_ARMOR_IMAGE_TEMPLATE)")
            base = self.image_base
        item = {"byteItem": {"byteDataType": BYTE_TYPES.get(doc.kind, "BYTE_ITEM_TYPE_UNSPECIFIED"),
                             "byteData": base64.b64encode(doc.data).decode()}}
        try:
            verdict = await asyncio.wait_for(self._post(base, stage, item), self.timeout_s)
        except asyncio.TimeoutError:
            verdict = Verdict(screener=self.name, stage=stage, error=f"timeout after {self.timeout_s}s")
        except Exception as exc:  # noqa: BLE001 - never raises
            verdict = Verdict(screener=self.name, stage=stage, error=f"{type(exc).__name__}: {exc}")
        verdict.latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return verdict

    async def _post(self, base: str, stage: Stage, data: dict) -> Verdict:
        if stage == "prompt":
            url, body = f"{base}:sanitizeUserPrompt", {"userPromptData": data}
        else:
            url, body = f"{base}:sanitizeModelResponse", {"modelResponseData": data}
        token = await self._token()
        resp = await self._client.post(url, json=body, headers={"Authorization": f"Bearer {token}"})
        if resp.status_code != 200:
            return Verdict(
                screener=self.name, stage=stage, error=f"HTTP {resp.status_code}: {resp.text[:200]}"
            )
        return parse_sanitization(resp.json(), stage, self.name)

    async def aclose(self) -> None:
        await self._client.aclose()
