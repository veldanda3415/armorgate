"""Local Llama Prompt Guard 2 classifier: the fair local prompt-injection baseline.

Llama Guard classifies harmful content and isn't an injection detector (PLAN.md §4.4).
Prompt Guard 2 is Meta's small classifier built for prompt attacks (jailbreaks and
explicit injected instructions), so it's the like-for-like local comparison with
Model Armor's `pi_and_jailbreak` filter.

Runs in-process (transformers + torch, optional extra `promptguard`) from a local
directory only: it never downloads anything at screen time. Text longer than the
model's 512-token window is split into overlapping windows and the highest
malicious score wins, as Meta recommends.
"""
from __future__ import annotations

import asyncio
import threading
from pathlib import Path
from typing import Any, Protocol

from armorgate.screeners.base import Screener
from armorgate.verdict import Stage, Verdict


class Classifier(Protocol):
    def scores(self, text: str) -> list[float]:
        """Malicious probability for each window of `text`."""


class TransformersClassifier:
    """Loads the model from a local directory on first use. Thread-safe."""

    def __init__(self, model_path: str, max_length: int = 512, stride: int = 64) -> None:
        self.model_path = model_path
        self.max_length = max_length
        self.stride = stride
        self._lock = threading.Lock()
        self._tok = None
        self._model = None
        self._malicious_idx = 1

    def load(self) -> None:
        with self._lock:
            if self._model is not None:
                return
            if not Path(self.model_path).is_dir():
                raise FileNotFoundError(
                    f"Prompt Guard model directory not found: {self.model_path} "
                    "(download it with scripts/get_prompt_guard.sh after accepting Meta's license)")
            try:
                import torch  # noqa: F401
                from transformers import AutoModelForSequenceClassification, AutoTokenizer
            except ImportError as exc:  # pragma: no cover - depends on the environment
                raise ImportError("prompt_guard needs the optional extra: pip install -e '.[promptguard]'") from exc
            tok = AutoTokenizer.from_pretrained(self.model_path, local_files_only=True)
            model = AutoModelForSequenceClassification.from_pretrained(self.model_path, local_files_only=True)
            model.eval()
            labels = {i: str(l).upper() for i, l in model.config.id2label.items()}
            self._malicious_idx = next((i for i, l in labels.items() if "MALICIOUS" in l or l == "LABEL_1"),
                                       max(labels))
            self._tok, self._model = tok, model

    def scores(self, text: str) -> list[float]:
        self.load()
        import torch

        enc = self._tok(text, truncation=True, max_length=self.max_length, stride=self.stride,
                        return_overflowing_tokens=True, padding=True, return_tensors="pt")
        inputs = {k: v for k, v in enc.items() if k in ("input_ids", "attention_mask", "token_type_ids")}
        with torch.no_grad():
            probs = torch.softmax(self._model(**inputs).logits, dim=-1)
        return probs[:, self._malicious_idx].tolist()


class PromptGuardScreener(Screener):
    name = "prompt_guard"

    def __init__(
        self,
        model_path: str = "models/Llama-Prompt-Guard-2-22M",
        threshold: float = 0.5,
        timeout_s: float = 5.0,
        classifier: Classifier | None = None,
    ) -> None:
        super().__init__(timeout_s)
        self.threshold = threshold
        self.model_path = model_path
        self._clf = classifier or TransformersClassifier(model_path)

    async def warmup(self) -> str | None:
        """Load the model outside any per-request timeout. Returns an error string, never raises."""
        load = getattr(self._clf, "load", None)
        if load is None:
            return None
        try:
            await asyncio.to_thread(load)
            return None
        except Exception as exc:  # noqa: BLE001
            return f"{type(exc).__name__}: {exc}"

    async def _screen(self, text: str, stage: Stage, context: dict[str, Any]) -> Verdict:
        if not text.strip():
            return Verdict(screener=self.name, stage=stage, raw={"scores": []})
        scores = await asyncio.to_thread(self._clf.scores, text)
        top = max(scores) if scores else 0.0
        flagged = top >= self.threshold
        return Verdict(
            screener=self.name,
            stage=stage,
            flagged=flagged,
            categories=["prompt_guard:malicious"] if flagged else [],
            raw={"max_score": round(top, 4), "windows": len(scores)},
        )
