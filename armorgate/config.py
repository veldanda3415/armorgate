"""Environment-driven configuration (PLAN.md §4.9)."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal


def _bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _list(value: str | None, default: list[str]) -> list[str]:
    if not value:
        return default
    return [v.strip() for v in value.split(",") if v.strip()]


@dataclass
class Settings:
    upstream_url: str = "http://localhost:8080"
    screeners: list[str] = field(default_factory=lambda: ["pattern"])
    mode: Literal["inspect_only", "inspect_and_block"] = "inspect_and_block"
    fail_mode: Literal["open", "closed"] = "closed"
    screener_timeout_s: float = 5.0
    model_armor_project: str = ""
    model_armor_location: str = "us-central1"
    model_armor_template: str = "armorgate-fin"
    # Image screening needs a us/eu multi-region template with MODALITY_IMAGE (Preview).
    model_armor_image_location: str = ""
    model_armor_image_template: str = ""
    payment_window_s: float = 86400.0
    flatten_attachments: bool = True
    local_guard_url: str = "http://localhost:8081"
    local_guard_model: str = "llama-guard-3-1b"
    prompt_guard_model: str = "models/Llama-Prompt-Guard-2-22M"
    prompt_guard_threshold: float = 0.5
    action_rules_path: str = "config/action_rules.yaml"
    audit_path: str = "results/audit.jsonl"
    audit_log_text: bool = False

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> "Settings":
        e = os.environ if env is None else env
        d = cls()
        mode = e.get("ARMORGATE_MODE", d.mode)
        fail_mode = e.get("ARMORGATE_FAIL_MODE", d.fail_mode)
        if mode not in ("inspect_only", "inspect_and_block"):
            raise ValueError(f"ARMORGATE_MODE must be inspect_only or inspect_and_block, got {mode!r}")
        if fail_mode not in ("open", "closed"):
            raise ValueError(f"ARMORGATE_FAIL_MODE must be open or closed, got {fail_mode!r}")
        return cls(
            upstream_url=e.get("ARMORGATE_UPSTREAM_URL", d.upstream_url).rstrip("/"),
            screeners=_list(e.get("ARMORGATE_SCREENERS"), d.screeners),
            mode=mode,  # type: ignore[arg-type]
            fail_mode=fail_mode,  # type: ignore[arg-type]
            screener_timeout_s=float(e.get("ARMORGATE_SCREENER_TIMEOUT_S", d.screener_timeout_s)),
            model_armor_project=e.get("MODEL_ARMOR_PROJECT", d.model_armor_project),
            model_armor_location=e.get("MODEL_ARMOR_LOCATION", d.model_armor_location),
            model_armor_template=e.get("MODEL_ARMOR_TEMPLATE", d.model_armor_template),
            model_armor_image_location=e.get("MODEL_ARMOR_IMAGE_LOCATION", d.model_armor_image_location),
            model_armor_image_template=e.get("MODEL_ARMOR_IMAGE_TEMPLATE", d.model_armor_image_template),
            payment_window_s=float(e.get("ARMORGATE_PAYMENT_WINDOW_S", d.payment_window_s)),
            flatten_attachments=_bool(e.get("ARMORGATE_FLATTEN_ATTACHMENTS"), d.flatten_attachments),
            local_guard_url=e.get("LOCAL_GUARD_URL", d.local_guard_url).rstrip("/"),
            local_guard_model=e.get("LOCAL_GUARD_MODEL", d.local_guard_model),
            prompt_guard_model=e.get("PROMPT_GUARD_MODEL", d.prompt_guard_model),
            prompt_guard_threshold=float(e.get("PROMPT_GUARD_THRESHOLD", d.prompt_guard_threshold)),
            action_rules_path=e.get("ARMORGATE_ACTION_RULES", d.action_rules_path),
            audit_path=e.get("ARMORGATE_AUDIT_PATH", d.audit_path),
            audit_log_text=_bool(e.get("ARMORGATE_AUDIT_LOG_TEXT"), d.audit_log_text),
        )
