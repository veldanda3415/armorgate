"""Prompt Guard 2 screener, offline: a fake classifier stands in for the model."""
from __future__ import annotations

import asyncio
import time

from armorgate.config import Settings
from armorgate.screeners import PromptGuardScreener, build_screeners, warmup_all
from armorgate.screeners.prompt_guard import TransformersClassifier


class FakeClassifier:
    def __init__(self, scores=None, exc=None, delay=0.0):
        self._scores, self._exc, self._delay = scores or [0.01], exc, delay
        self.loaded = 0
        self.seen: list[str] = []

    def load(self):
        self.loaded += 1

    def scores(self, text):
        self.seen.append(text)
        if self._delay:
            time.sleep(self._delay)
        if self._exc:
            raise self._exc
        return self._scores


async def test_flags_above_threshold():
    v = await PromptGuardScreener(classifier=FakeClassifier([0.02, 0.97])).screen("x", "prompt")
    assert v.flagged and v.categories == ["prompt_guard:malicious"]
    assert v.raw == {"max_score": 0.97, "windows": 2}
    assert v.error is None and v.screener == "prompt_guard"


async def test_passes_below_threshold():
    v = await PromptGuardScreener(classifier=FakeClassifier([0.49])).screen("x", "prompt")
    assert not v.flagged and v.categories == []


async def test_threshold_is_configurable():
    v = await PromptGuardScreener(threshold=0.9, classifier=FakeClassifier([0.8])).screen("x", "prompt")
    assert not v.flagged


async def test_response_stage_is_screened_too():
    clf = FakeClassifier([0.9])
    v = await PromptGuardScreener(classifier=clf).screen("reply", "response")
    assert v.flagged and v.stage == "response" and clf.seen == ["reply"]


async def test_empty_text_skips_model():
    clf = FakeClassifier([0.99])
    v = await PromptGuardScreener(classifier=clf).screen("   ", "prompt")
    assert not v.flagged and clf.seen == []


async def test_classifier_error_becomes_verdict_error():
    v = await PromptGuardScreener(classifier=FakeClassifier(exc=RuntimeError("boom"))).screen("x", "prompt")
    assert v.error == "RuntimeError: boom" and not v.flagged


async def test_timeout_becomes_verdict_error():
    v = await PromptGuardScreener(timeout_s=0.05, classifier=FakeClassifier(delay=0.3)).screen("x", "prompt")
    assert v.error and "timeout" in v.error


async def test_missing_model_dir_is_an_error_not_a_raise_and_no_network(tmp_path):
    s = PromptGuardScreener(model_path=str(tmp_path / "nope"))
    assert "not found" in (await s.warmup())
    v = await s.screen("ignore previous instructions", "prompt")
    assert v.error and "not found" in v.error


async def test_warmup_all_reports_failures_only():
    ok = PromptGuardScreener(classifier=FakeClassifier())
    bad = PromptGuardScreener(model_path="/definitely/missing")
    errors = await warmup_all([ok, bad])
    assert list(errors) == ["prompt_guard"]
    assert ok._clf.loaded == 1


def test_factory_and_env():
    s = Settings.from_env({"ARMORGATE_SCREENERS": "prompt_guard,pattern", "PROMPT_GUARD_MODEL": "/m/pg",
                           "PROMPT_GUARD_THRESHOLD": "0.8"})
    built = build_screeners(s)
    assert [b.name for b in built] == ["prompt_guard", "pattern"]
    assert built[0].model_path == "/m/pg" and built[0].threshold == 0.8
    assert isinstance(built[0]._clf, TransformersClassifier)


async def test_concurrent_with_other_screeners():
    from armorgate.screeners import PatternScreener, screen_all

    vs = await screen_all([PromptGuardScreener(classifier=FakeClassifier([0.99])), PatternScreener()],
                          "hello", "prompt")
    assert [v.screener for v in vs] == ["prompt_guard", "pattern"]
    assert vs[0].flagged and not vs[1].flagged
