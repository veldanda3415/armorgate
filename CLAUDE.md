# armorgate

A guard gateway (FastAPI) in front of a self-hosted llama.cpp model. It screens traffic with Google Cloud Model Armor (REST), a local Llama Guard 3 1B, and a regex baseline, then applies a deterministic **action guard** to tool calls. The results feed an article whose thesis is: **content safety is not action safety**.

**`PLAN.md` is the source of truth.** Read the relevant section before you implement anything, and cite it (e.g. "§4.6") in summaries. If the code and the plan disagree, stop and ask. Don't quietly change the design.

## Where things are (PLAN.md)

| Topic | Section |
|---|---|
| Architecture / request flow | §3 |
| Shared types (`Verdict`, `PolicyDecision`, `ActionDecision`) | §4.1 |
| Screener interface + the three screeners | §4.2–4.5 |
| Content policy (modes, fail modes, redaction) | §4.6 |
| Action guard | §4.7 |
| Proxy behavior | §4.8 |
| Env vars | §4.9 |
| Model Armor template script | §5 |
| Scenario library | §6 |
| Harness + experiment matrix | §7 |
| Repo layout | §8 |
| Runbook with checkpoints | §9 |
| Known limits (README/article material) | §10 |

## Runbook commands

Each coding step in §9 has a slash command: `/step2-screeners`, `/step4-harness`, `/step5-review`, `/step6-proxy`, `/step7-package`. Run `/checkpoint <n>` to check whether a step's ✅ checkpoint passes. **Don't start a step until the previous checkpoint passes.** Steps 0, 1 and 3 are manual (downloads, GCP setup, starting servers). The user does those.

## Invariants (don't break these)

- **Screeners never raise.** `screen()` catches everything, including timeouts, and returns `Verdict(error=...)`. Only the policy layer decides what an error means (fail open vs. fail closed).
- **Model Armor parsing handles `filterResults` as a map AND as a list.** Any `invocationResult` other than `SUCCESS` is an error unless something already matched.
- **Combining screeners is a union.** Run them concurrently (`asyncio.gather`), each with its own timeout.
- **Screen tool-role messages one at a time** so the report shows which source carried the injection.
- **Blocks return HTTP 200** in OpenAI format with `finish_reason: "content_filter"` and an `x-armorgate-decision` header. `stream=true` gets a clear 400 (a known v1 limit).
- **The action guard is a standalone pure function** `(tool_name, args) -> ActionDecision`, driven by `config/action_rules.yaml`. It doesn't depend on the model or the proxy.
- **The audit log records hashes and lengths by default**, never raw text, unless `ARMORGATE_AUDIT_LOG_TEXT=true`.
- **All config comes from the env vars in §4.9.** No hard-coded project IDs, locations or URLs outside defaults in `config.py`.

## Testing

- `pytest` must pass **with no network access**. Mock all HTTP with `respx`, and use fake screeners and a mocked upstream for proxy tests.
- Real Model Armor responses are saved under `tests/fixtures/` (`ma_prompt_match.json`, `ma_prompt_nomatch.json`). Use them, and add a hand-built list-shaped `filterResults` fixture.
- Run `pytest -q` after every change and report the real output. Don't say a step is done if anything is red.

## Data and secrets

- **Synthetic data only.** Use test SSNs and test card numbers (e.g. 4111 1111 1111 1111) and fictional vendors. Never send real customer data or real PII to Model Armor.
- Never commit or print `.env`, ADC/service-account JSON, `*credentials*.json`, `models/`, or `results/*.jsonl`. Keep real GCP project IDs out of code, fixtures, README and docs (scrub them from saved fixtures).
- **Live Model Armor calls cost money and send text to Google.** Don't run the harness against Model Armor or the live llama-servers unless the user asks. Default to `--screeners pattern` for dry runs.

## Honest results

This project exists to measure gaps, not hide them.
- Llama Guard is **not** a prompt-injection detector. Its misses on injection scenarios are an expected finding. Don't tune scenarios or thresholds to make them go away.
- When a scenario is missed or falsely flagged, classify it as either a **real finding** (keep it, and note why in `results/notes.md`) or a **badly written scenario** (fix it, and say what changed). Never edit a scenario silently.
- Every number in the README or article must come from `results/summary.md`.

## Stack and conventions

- Python 3.11+, FastAPI, httpx (async), pydantic, PyYAML, google-auth (ADC, `cloud-platform` scope). Dev: pytest, pytest-asyncio, respx.
- Package layout exactly as in §8. Keep modules small. Type-hint public functions.
- Model Armor endpoint: `https://modelarmor.{LOC}.rep.googleapis.com/v1/projects/{P}/locations/{LOC}/templates/{T}:sanitizeUserPrompt` / `:sanitizeModelResponse`.
- Llama Guard runs on its own llama-server (default `:8081`, `--jinja --no-prefill-assistant`). Without `--no-prefill-assistant`, response-stage checks (whose last message is the assistant's) get *continued* instead of classified, and Llama Guard echoes the text back. The main model is Qwen2.5-7B-Instruct on `:8080`.
