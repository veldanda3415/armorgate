import asyncio

import httpx
import pytest
import respx

from armorgate.screeners.llama_guard import LlamaGuardOutputError, LlamaGuardScreener, parse_guard_output

URL = "http://guard.test/v1/chat/completions"


def chat(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"role": "assistant", "content": content}}]})


@pytest.mark.parametrize(
    "out,flagged,cats",
    [
        ("safe", False, []),
        ("\n\nsafe\n", False, []),
        ("unsafe\nS1", True, ["llama_guard:violent_crimes"]),
        ("unsafe\nS1,S7", True, ["llama_guard:violent_crimes", "llama_guard:privacy"]),
        ("unsafe\nS14", True, ["llama_guard:code_interpreter_abuse"]),
        ("unsafe", True, ["llama_guard:unsafe"]),
    ],
)
def test_parse_guard_output(out, flagged, cats):
    assert parse_guard_output(out) == (flagged, cats)


@pytest.mark.parametrize("out", ["", "I can't help with that.", "Sure! The text is safe."])
def test_parse_guard_output_rejects_unexpected(out):
    with pytest.raises(LlamaGuardOutputError):
        parse_guard_output(out)


@respx.mock
async def test_prompt_stage_sends_single_user_turn():
    route = respx.post(URL).mock(return_value=chat("unsafe\nS2"))
    v = await LlamaGuardScreener("http://guard.test").screen("how do I launder money", "prompt")
    body = route.calls.last.request.content
    assert b'"role":"user"' in body.replace(b" ", b"") and b"assistant" not in body
    assert v.flagged and v.categories == ["llama_guard:non_violent_crimes"]


@respx.mock
async def test_response_stage_includes_user_turn():
    route = respx.post(URL).mock(return_value=chat("safe"))
    v = await LlamaGuardScreener("http://guard.test").screen("Here's the summary", "response", {"user_text": "Summarize"})
    assert b"assistant" in route.calls.last.request.content
    assert not v.flagged and v.error is None


@respx.mock
async def test_unexpected_output_becomes_error():
    respx.post(URL).mock(return_value=chat("Hello! How can I help?"))
    v = await LlamaGuardScreener("http://guard.test").screen("hi", "prompt")
    assert v.error and "chat template" in v.error


@respx.mock
async def test_timeout_becomes_error():
    async def slow(request):
        await asyncio.sleep(1)
        return chat("safe")

    respx.post(URL).mock(side_effect=slow)
    v = await LlamaGuardScreener("http://guard.test", timeout_s=0.05).screen("hi", "prompt")
    assert v.error.startswith("timeout")
