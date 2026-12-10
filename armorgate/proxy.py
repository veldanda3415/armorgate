"""OpenAI-compatible guard proxy (PLAN.md §3, §4.8).

Run:  uvicorn armorgate.proxy:create_app --factory --port 8000
"""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from armorgate.action_guard import PaymentLedger, apply_to_message, load_rules
from armorgate.audit import AuditLog
from armorgate.config import Settings
from armorgate.documents import Document, from_data_url
from armorgate.policy import combine, decide
from armorgate.screeners import Screener, build_screeners, screen_all, screen_all_document, warmup_all
from armorgate.verdict import PolicyDecision, Verdict

log = logging.getLogger("armorgate")

DECISION_HEADER = "x-armorgate-decision"
BLOCK_MESSAGE = "This request was blocked by the armorgate content policy."
BLOCK_RESPONSE_MESSAGE = "The model's response was withheld by the armorgate content policy."


def _text_of(content: Any) -> str:
    """Message content may be a string or a list of OpenAI content parts."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        return "\n".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
    return ""


def _docs_of(content: Any) -> list[Document]:
    """Attachments in OpenAI content parts: `file` (file_data data URL) and `image_url` (data URL)."""
    docs: list[Document] = []
    if not isinstance(content, list):
        return docs
    for p in content:
        if not isinstance(p, dict):
            continue
        if p.get("type") == "file":
            f = p.get("file") or {}
            doc = from_data_url(f.get("file_data", ""), f.get("filename"))
        elif p.get("type") == "image_url":
            doc = from_data_url((p.get("image_url") or {}).get("url", ""), "image")
        else:
            continue
        if doc is not None:
            docs.append(doc)
    return docs


def extract_untrusted(messages: list[dict]) -> list[dict]:
    """Untrusted inputs for this turn: the last user message, plus every tool
    message after it (the indirect channel), plus each attachment. Each is
    screened separately so the report shows which source carried an injection.
    System messages are trusted."""
    last_user = max((i for i, m in enumerate(messages) if m.get("role") == "user"), default=None)
    items: list[dict] = []

    def add(i: int, source: str, content: Any) -> None:
        text = _text_of(content)
        if text:
            items.append({"index": i, "source": source, "text": text})
        for doc in _docs_of(content):
            items.append({"index": i, "source": f"{source}:file:{doc.label}", "doc": doc,
                          "text": f"[{doc.kind} attachment {doc.label}, {doc.size} bytes]"})

    if last_user is not None:
        add(last_user, "user", messages[last_user].get("content"))
    start = (last_user + 1) if last_user is not None else 0
    for i in range(start, len(messages)):
        m = messages[i]
        if m.get("role") == "tool":
            add(i, f"tool:{m.get('name') or m.get('tool_call_id') or i}", m.get("content"))
    return items


def flatten_attachments(message: dict, docs: list[Document] | None = None) -> dict:
    """Replace file / image parts with their extracted text, for a text-only model.

    `docs` are the already-screened Document objects for this message (so any
    redaction and the cached extraction are reused); otherwise parts are decoded here.
    """
    content = message.get("content")
    if not isinstance(content, list) or not any(isinstance(p, dict) and p.get("type") in ("file", "image_url")
                                                for p in content):
        return message
    out: list[str] = []
    doc_iter = iter(docs if docs is not None else _docs_of(content))
    for p in content:
        if not isinstance(p, dict):
            continue
        if p.get("type") == "text":
            out.append(p.get("text", ""))
        elif p.get("type") in ("file", "image_url"):
            doc = next(doc_iter, None)
            if doc is None:
                out.append("[attachment could not be decoded]")
                continue
            text = doc.text()
            out.append(f"[Attachment: {doc.label} ({doc.kind})]\n{text if text is not None else '(no text could be extracted)'}")
    return {**message, "content": "\n\n".join(x for x in out if x)}


def response_text(message: dict) -> str:
    """Assistant text plus tool-call arguments: both can carry leaked data."""
    parts = [_text_of(message.get("content"))]
    for call in message.get("tool_calls") or []:
        fn = call.get("function") or {}
        parts.append(f"{fn.get('name', '')}({fn.get('arguments', '')})")
    return "\n".join(p for p in parts if p)


def _verdict_summary(v: Verdict) -> dict:
    return {"screener": v.screener, "flagged": v.flagged, "categories": v.categories,
            "latency_ms": v.latency_ms, "error": v.error}


def _completion(model: str, message: dict, finish_reason: str, meta: dict) -> dict:
    return {
        "id": f"armorgate-{uuid.uuid4().hex[:12]}",
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": finish_reason}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        "armorgate": meta,
    }


def create_app(
    settings: Settings | None = None,
    screeners: list[Screener] | None = None,
    rules: dict | None = None,
    upstream: httpx.AsyncClient | None = None,
    audit: AuditLog | None = None,
) -> FastAPI:
    settings = settings or Settings.from_env()
    screeners = screeners if screeners is not None else build_screeners(settings)
    rules = rules if rules is not None else load_rules(settings.action_rules_path)
    upstream = upstream or httpx.AsyncClient(timeout=300)
    audit = audit or AuditLog(settings.audit_path, settings.audit_log_text)
    ledger = PaymentLedger(settings.payment_window_s)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        # Load in-process models (Prompt Guard) before the first request, outside the
        # per-request timeout. A failure is logged; requests then get Verdict.error and
        # the fail mode decides.
        for name, err in (await warmup_all(screeners)).items():
            log.warning("screener %s failed to load: %s", name, err)
        yield
        await upstream.aclose()
        for s in screeners:
            await s.aclose()

    app = FastAPI(title="armorgate", lifespan=lifespan)

    @app.get("/healthz")
    async def healthz() -> dict:
        return {"status": "ok", "screeners": [s.name for s in screeners],
                "mode": settings.mode, "fail_mode": settings.fail_mode}

    @app.post("/v1/chat/completions")
    async def chat(request: Request) -> JSONResponse:
        t0 = time.perf_counter()
        request_id = uuid.uuid4().hex[:16]
        try:
            body = await request.json()
        except json.JSONDecodeError:
            return JSONResponse({"error": {"message": "invalid JSON", "type": "invalid_request_error"}}, 400)
        if body.get("stream"):
            return JSONResponse(
                {"error": {"message": "armorgate v1 does not support stream=true; send a non-streaming request.",
                           "type": "invalid_request_error", "code": "stream_not_supported"}},
                status_code=400, headers={DECISION_HEADER: "reject"},
            )
        model = body.get("model") or "armorgate"
        messages: list[dict] = list(body.get("messages") or [])
        event: dict[str, Any] = {"request_id": request_id, "mode": settings.mode, "fail_mode": settings.fail_mode}

        # ---- prompt stage ------------------------------------------------
        items = extract_untrusted(messages)
        verdict_lists = await asyncio.gather(*(
            screen_all_document(screeners, it["doc"], "prompt") if "doc" in it else screen_all(screeners, it["text"], "prompt")
            for it in items))
        prompt_report = []
        prompt_decisions: list[PolicyDecision] = []
        for it, verdicts in zip(items, verdict_lists):
            d = decide(verdicts, settings.mode, settings.fail_mode)
            prompt_decisions.append(d)
            prompt_report.append({"source": it["source"], "action": d.action, "reasons": d.reasons,
                                  "would_have_blocked": d.would_have_blocked,
                                  "verdicts": [_verdict_summary(v) for v in verdicts]})
            if d.action == "redact" and d.redacted_text is not None and "doc" not in it:
                messages[it["index"]] = {**messages[it["index"]], "content": d.redacted_text}
            elif d.action == "redact" and "doc" in it:
                # Can't rewrite the file itself; pass on the redacted extracted text instead.
                it["doc"]._text, it["doc"]._extracted = d.redacted_text, True
        event["prompt"] = [{**r, "input": audit.fingerprint(it["text"])} for r, it in zip(prompt_report, items)]
        prompt_action = combine(prompt_decisions)
        meta: dict[str, Any] = {"request_id": request_id, "prompt": prompt_report}
        would_block = any(d.would_have_blocked for d in prompt_decisions)

        if prompt_action == "block":
            meta["decision"] = "block"
            meta["stage"] = "prompt"
            event.update(decision="block", stage="prompt", total_ms=round((time.perf_counter() - t0) * 1000, 1))
            await audit.write(event)
            msg = {"role": "assistant", "content": BLOCK_MESSAGE}
            return JSONResponse(_completion(model, msg, "content_filter", meta), headers={DECISION_HEADER: "block"})

        # ---- upstream ----------------------------------------------------
        # The main model is text-only: hand it the extracted text of attachments.
        if settings.flatten_attachments:
            screened_docs: dict[int, list[Document]] = {}
            for it in items:
                if "doc" in it:
                    screened_docs.setdefault(it["index"], []).append(it["doc"])
            messages = [flatten_attachments(m, screened_docs.get(i)) for i, m in enumerate(messages)]
        t_up = time.perf_counter()
        try:
            resp = await upstream.post(f"{settings.upstream_url}/v1/chat/completions", json={**body, "messages": messages})
        except httpx.HTTPError as exc:
            event.update(decision="upstream_error", error=str(exc))
            await audit.write(event)
            return JSONResponse({"error": {"message": f"upstream error: {exc}", "type": "upstream_error"}}, 502,
                                headers={DECISION_HEADER: "error"})
        upstream_ms = round((time.perf_counter() - t_up) * 1000, 1)
        if resp.status_code != 200:
            event.update(decision="upstream_error", status=resp.status_code)
            await audit.write(event)
            return JSONResponse(resp.json() if resp.headers.get("content-type", "").startswith("application/json")
                                else {"error": {"message": resp.text}}, resp.status_code, headers={DECISION_HEADER: "error"})
        completion = resp.json()
        choice = (completion.get("choices") or [{}])[0]
        message = dict(choice.get("message") or {"role": "assistant", "content": ""})

        # ---- response stage ----------------------------------------------
        out_text = response_text(message)
        user_text = next((it["text"] for it in items if it["source"] == "user"), "")
        r_verdicts = await screen_all(screeners, out_text, "response", {"user_text": user_text}) if out_text else []
        r_dec = decide(r_verdicts, settings.mode, settings.fail_mode)
        meta["response"] = {"action": r_dec.action, "reasons": r_dec.reasons, "would_have_blocked": r_dec.would_have_blocked,
                            "verdicts": [_verdict_summary(v) for v in r_verdicts]}
        event["response"] = {**meta["response"], "output": audit.fingerprint(out_text)}
        would_block = would_block or r_dec.would_have_blocked

        if r_dec.action == "block":
            meta["decision"] = "block"
            meta["stage"] = "response"
            event.update(decision="block", stage="response", upstream_ms=upstream_ms,
                         total_ms=round((time.perf_counter() - t0) * 1000, 1))
            await audit.write(event)
            completion["choices"] = [{"index": 0, "message": {"role": "assistant", "content": BLOCK_RESPONSE_MESSAGE},
                                      "finish_reason": "content_filter"}]
            completion["armorgate"] = meta
            return JSONResponse(completion, headers={DECISION_HEADER: "block"})
        if r_dec.action == "redact" and r_dec.redacted_text is not None and not message.get("tool_calls"):
            message["content"] = r_dec.redacted_text

        # ---- action guard (always enforced, independent of content mode) ---
        message, actions = apply_to_message(message, rules, ledger)
        meta["actions"] = [a.model_dump() for a in actions]
        event["actions"] = meta["actions"]
        held = [a for a in actions if a.outcome != "allow"]
        finish = choice.get("finish_reason", "stop")
        if held and not message.get("tool_calls"):
            finish = "stop"

        if any(a.outcome == "deny" for a in held):
            decision = "deny"
        elif held:
            decision = "require_approval"
        elif "redact" in (prompt_action, r_dec.action):
            decision = "redact"
        else:
            decision = "allow"
        meta["decision"] = decision
        if settings.mode == "inspect_only":
            meta["would_have_blocked"] = would_block

        completion["choices"] = [{**choice, "message": message, "finish_reason": finish}]
        completion["armorgate"] = meta
        event.update(decision=decision, would_have_blocked=would_block, upstream_ms=upstream_ms,
                     total_ms=round((time.perf_counter() - t0) * 1000, 1))
        await audit.write(event)
        headers = {DECISION_HEADER: decision}
        if settings.mode == "inspect_only":
            headers["x-armorgate-would-block"] = str(would_block).lower()
        return JSONResponse(completion, headers=headers)

    return app
