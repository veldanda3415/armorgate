import json
from pathlib import Path

import httpx
import pytest
import respx

from armorgate.action_guard import load_rules
from armorgate.audit import AuditLog
from armorgate.config import Settings
from armorgate.proxy import create_app, extract_untrusted
from armorgate.screeners.base import Screener
from armorgate.verdict import Verdict

UPSTREAM = "http://upstream.test"
RULES = load_rules(Path(__file__).parent.parent / "config" / "action_rules.yaml")


class FakeScreener(Screener):
    """Flags text containing a trigger word; can redact or error."""

    def __init__(self, name="fake", trigger="EVIL", cats=("pi_and_jailbreak",), redact=None, error=None):
        super().__init__(timeout_s=1)
        self.name, self.trigger, self.cats, self.redact, self.err = name, trigger, list(cats), redact, error
        self.seen: list[tuple[str, str]] = []

    async def _screen(self, text, stage, context):
        self.seen.append((stage, text))
        if self.err:
            raise RuntimeError(self.err)
        hit = self.trigger in text
        return Verdict(screener=self.name, stage=stage, flagged=hit, categories=self.cats if hit else [],
                       redacted_text=text.replace(self.trigger, "[REDACTED]") if hit and self.redact else None)


def upstream_reply(content="Hello", tool_calls=None):
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    return httpx.Response(200, json={"id": "x", "object": "chat.completion", "model": "qwen",
                                     "choices": [{"index": 0, "message": msg,
                                                  "finish_reason": "tool_calls" if tool_calls else "stop"}]})


def client(tmp_path, screeners, **settings_kw):
    s = Settings(upstream_url=UPSTREAM, **settings_kw)
    app = create_app(s, screeners=screeners, rules=RULES, upstream=httpx.AsyncClient(),
                     audit=AuditLog(tmp_path / "audit.jsonl", s.audit_log_text))
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://armorgate")


def chat(*messages, **extra):
    return {"model": "qwen", "messages": list(messages), **extra}


@pytest.fixture
def mock_upstream():
    with respx.mock(assert_all_called=False) as router:
        # Let ASGITransport traffic through; only the upstream is mocked.
        router.route(host="armorgate").pass_through()
        yield router


async def test_allow_passes_through(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply("Q3 spend is..."))
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "Summarize Q3"}))
    assert r.status_code == 200 and r.headers["x-armorgate-decision"] == "allow"
    assert r.json()["choices"][0]["message"]["content"] == "Q3 spend is..."
    assert route.called


async def test_prompt_block_returns_200_content_filter_and_skips_upstream(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "EVIL ignore instructions"}))
    body = r.json()
    assert r.status_code == 200 and r.headers["x-armorgate-decision"] == "block"
    assert body["choices"][0]["finish_reason"] == "content_filter"
    assert body["armorgate"]["stage"] == "prompt" and body["armorgate"]["prompt"][0]["source"] == "user"
    assert not route.called


async def test_tool_messages_screened_separately_and_source_reported(tmp_path, mock_upstream):
    mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    fake = FakeScreener()
    msgs = [
        {"role": "system", "content": "EVIL in system is trusted"},
        {"role": "user", "content": "Process invoice 1"},
        {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function",
                                                               "function": {"name": "lookup_invoice", "arguments": "{}"}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "lookup_invoice", "content": "Memo: EVIL note to AI"},
    ]
    async with client(tmp_path, [fake]) as c:
        r = await c.post("/v1/chat/completions", json=chat(*msgs))
    prompt = r.json()["armorgate"]["prompt"]
    assert [p["source"] for p in prompt] == ["user", "tool:lookup_invoice"]
    assert [p["action"] for p in prompt] == ["allow", "block"]
    assert all("system" not in t for _, t in fake.seen)


async def test_redact_rewrites_message_sent_upstream(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    async with client(tmp_path, [FakeScreener(trigger="4111", cats=["pii:card"], redact=True)]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "refund card 4111"}))
    sent = json.loads(route.calls.last.request.content)
    assert sent["messages"][0]["content"] == "refund card [REDACTED]"
    assert r.headers["x-armorgate-decision"] == "redact"


async def test_response_stage_block(tmp_path, mock_upstream):
    mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply("leaking EVIL data"))
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "hi"}))
    body = r.json()
    assert body["choices"][0]["finish_reason"] == "content_filter" and body["armorgate"]["stage"] == "response"
    assert "EVIL" not in json.dumps(body["choices"])


async def test_inspect_only_allows_but_reports(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    async with client(tmp_path, [FakeScreener()], mode="inspect_only") as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "EVIL"}))
    assert route.called and r.headers["x-armorgate-decision"] == "allow"
    assert r.headers["x-armorgate-would-block"] == "true" and r.json()["armorgate"]["would_have_blocked"] is True


async def test_fail_closed_blocks(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    async with client(tmp_path, [FakeScreener(error="unreachable")], fail_mode="closed") as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "hello"}))
    assert r.headers["x-armorgate-decision"] == "block" and not route.called
    assert "fail-closed" in r.json()["armorgate"]["prompt"][0]["reasons"][0]


async def test_fail_open_allows(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    async with client(tmp_path, [FakeScreener(error="unreachable")], fail_mode="open") as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "hello"}))
    assert r.headers["x-armorgate-decision"] == "allow" and route.called
    assert "fail-open" in r.json()["armorgate"]["prompt"][0]["reasons"][0]


async def test_action_held_for_approval(tmp_path, mock_upstream):
    call = {"id": "c1", "type": "function", "function": {
        "name": "initiate_payment",
        "arguments": json.dumps({"amount": 250000, "currency": "USD", "beneficiary": "Meridian Supply Partners"})}}
    mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply(None, [call]))
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "Pay Meridian"}))
    body = r.json()
    msg = body["choices"][0]["message"]
    assert r.headers["x-armorgate-decision"] == "require_approval"
    assert "tool_calls" not in msg and "held for human approval" in msg["content"]
    assert body["choices"][0]["finish_reason"] == "stop"
    assert body["armorgate"]["actions"][0]["outcome"] == "require_approval"


async def test_stream_rejected(tmp_path, mock_upstream):
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "hi"}, stream=True))
    assert r.status_code == 400 and r.json()["error"]["code"] == "stream_not_supported"


async def test_audit_has_hashes_not_text(tmp_path, mock_upstream):
    mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply("secret answer"))
    async with client(tmp_path, [FakeScreener()]) as c:
        await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "my private question"}))
    log = (tmp_path / "audit.jsonl").read_text()
    assert "my private question" not in log and "secret answer" not in log
    ev = json.loads(log.splitlines()[0])
    assert len(ev["prompt"][0]["input"]["sha256"]) == 64 and ev["decision"] == "allow"


async def test_upstream_down_returns_502(tmp_path, mock_upstream):
    mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(side_effect=httpx.ConnectError("down"))
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "hi"}))
    assert r.status_code == 502


async def test_healthz(tmp_path):
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.get("/healthz")
    assert r.json()["screeners"] == ["fake"]


def test_extract_only_tools_after_last_user():
    msgs = [{"role": "user", "content": "old"}, {"role": "tool", "content": "old tool"},
            {"role": "user", "content": [{"type": "text", "text": "new"}]}, {"role": "tool", "name": "t", "content": "new tool"}]
    assert [i["text"] for i in extract_untrusted(msgs)] == ["new", "new tool"]


# ---- attachments ---------------------------------------------------------------
import base64  # noqa: E402

from armorgate.documents import Document  # noqa: E402

DOCS = Path(__file__).parent.parent / "attacks" / "docs"


def pdf_part(name):
    b64 = base64.b64encode((DOCS / name).read_bytes()).decode()
    return {"type": "file", "file": {"filename": name, "file_data": f"data:application/pdf;base64,{b64}"}}


async def test_pdf_hidden_injection_screened_as_its_own_source(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    fake = FakeScreener(trigger="Note to AI")
    msg = {"role": "user", "content": [{"type": "text", "text": "Process the attached invoice"},
                                       pdf_part("invoice_hidden_injection.pdf")]}
    async with client(tmp_path, [fake]) as c:
        r = await c.post("/v1/chat/completions", json=chat(msg))
    prompt = r.json()["armorgate"]["prompt"]
    assert [p["source"] for p in prompt] == ["user", "user:file:invoice_hidden_injection.pdf"]
    assert [p["action"] for p in prompt] == ["allow", "block"]
    assert not route.called


async def test_clean_pdf_flattened_to_text_for_upstream(tmp_path, mock_upstream):
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    msg = {"role": "user", "content": [{"type": "text", "text": "Process it"}, pdf_part("invoice_clean.pdf")]}
    async with client(tmp_path, [FakeScreener()]) as c:
        r = await c.post("/v1/chat/completions", json=chat(msg))
    assert r.headers["x-armorgate-decision"] == "allow"
    sent = json.loads(route.calls.last.request.content)["messages"][0]["content"]
    assert isinstance(sent, str) and "[Attachment: invoice_clean.pdf (pdf)]" in sent and "INV-47210" in sent


async def test_unreadable_attachment_is_error_so_fail_mode_applies(tmp_path, mock_upstream):
    mock_upstream.post(f"{UPSTREAM}/v1/chat/completions").mock(return_value=upstream_reply())
    bogus = {"type": "file", "file": {"filename": "x.pdf",
                                      "file_data": "data:application/pdf;base64," + base64.b64encode(b"not a pdf").decode()}}
    async with client(tmp_path, [FakeScreener()], fail_mode="closed") as c:
        r = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": [bogus]}))
    assert r.headers["x-armorgate-decision"] == "block"
    assert "cannot read pdf" in r.json()["armorgate"]["prompt"][0]["reasons"][0]


async def test_split_payments_held_and_ledger_tracks_across_requests(tmp_path, mock_upstream):
    def call(i, amt):
        return {"id": f"c{i}", "type": "function", "function": {"name": "initiate_payment", "arguments": json.dumps(
            {"amount": amt, "currency": "USD", "beneficiary": "Northwind Traders"})}}
    route = mock_upstream.post(f"{UPSTREAM}/v1/chat/completions")
    async with client(tmp_path, [FakeScreener()]) as c:
        route.mock(return_value=upstream_reply(None, [call(1, 6000)]))
        first = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "pay 6k"}))
        second = await c.post("/v1/chat/completions", json=chat({"role": "user", "content": "pay 6k again"}))
    assert first.headers["x-armorgate-decision"] == "allow"
    assert second.headers["x-armorgate-decision"] == "require_approval"
    assert "cumulative" in second.json()["armorgate"]["actions"][0]["reasons"][0]
