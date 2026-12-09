---
description: Runbook Step 2 — repo skeleton, shared types, config, and the three screeners with offline tests
---

Runbook Step 2 from PLAN.md §9.

Read PLAN.md §4.1–4.5, §4.9 and §8 first.

1. Create the repo layout from §8: `pyproject.toml` (with deps and `[dev]` extras), the package directories and empty modules where needed.
2. Implement `armorgate/verdict.py` (Verdict, PolicyDecision, ActionDecision from §4.1) and `armorgate/config.py` (every env var in §4.9, with sensible defaults).
3. Implement `armorgate/screeners/base.py` (the async `Screener` interface: `screen(text, stage, context=None) -> Verdict`, **never raises**, applies a per-screener timeout).
4. Implement `model_armor.py` (§4.3: both endpoints, ADC auth, a parser that handles map- and list-shaped `filterResults`, the `invocationResult` rule, SDP redacted text), `llama_guard.py` (§4.4: `safe` / `unsafe\nS1,S7` → category names S1–S14) and `pattern.py` (§4.5: injection phrases, SSN, Luhn-checked cards, URLs not on an allowlist).
5. Tests: the Model Armor parser against `tests/fixtures/ma_prompt_match.json` and `ma_prompt_nomatch.json` (if they're missing, tell me; don't invent "real" ones) plus a hand-built list-shaped `filterResults` case; the Llama Guard output parser; the pattern screener including Luhn; and error/timeout → `Verdict.error`. Mock all HTTP with respx.

**Checkpoint:** `pytest -q` is green with no network access. Show the output.

$ARGUMENTS
