"""Screener implementations and a factory driven by Settings."""
from __future__ import annotations

import asyncio
from typing import Any

from armorgate.config import Settings
from armorgate.screeners.base import Screener, is_sensitive_category
from armorgate.screeners.llama_guard import LlamaGuardScreener
from armorgate.screeners.model_armor import ModelArmorScreener
from armorgate.screeners.pattern import PatternScreener
from armorgate.verdict import Stage, Verdict

__all__ = [
    "Screener",
    "ModelArmorScreener",
    "LlamaGuardScreener",
    "PatternScreener",
    "build_screeners",
    "screen_all",
    "screen_all_document",
    "is_sensitive_category",
]


def build_screeners(settings: Settings, names: list[str] | None = None) -> list[Screener]:
    out: list[Screener] = []
    for name in names or settings.screeners:
        if name == "model_armor":
            out.append(
                ModelArmorScreener(
                    project=settings.model_armor_project,
                    location=settings.model_armor_location,
                    template=settings.model_armor_template,
                    timeout_s=settings.screener_timeout_s,
                    image_location=settings.model_armor_image_location,
                    image_template=settings.model_armor_image_template,
                )
            )
        elif name == "llama_guard":
            out.append(
                LlamaGuardScreener(
                    base_url=settings.local_guard_url,
                    model=settings.local_guard_model,
                    timeout_s=settings.screener_timeout_s,
                )
            )
        elif name == "pattern":
            out.append(PatternScreener(timeout_s=settings.screener_timeout_s))
        else:
            raise ValueError(f"unknown screener {name!r} (expected model_armor, llama_guard, pattern)")
    return out


async def screen_all(
    screeners: list[Screener], text: str, stage: Stage, context: dict[str, Any] | None = None
) -> list[Verdict]:
    """Run every screener concurrently. Never raises (each screener never raises)."""
    return list(await asyncio.gather(*(s.screen(text, stage, context) for s in screeners)))


async def screen_all_document(
    screeners: list[Screener], doc, stage: Stage, context: dict[str, Any] | None = None
) -> list[Verdict]:
    """Same as screen_all, for an attachment (PDF / image / text file)."""
    return list(await asyncio.gather(*(s.screen_document(doc, stage, context) for s in screeners)))
