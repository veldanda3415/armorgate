---
description: Runbook Step 6 — content policy, audit log, FastAPI proxy, proxy tests, and the e2e harness
---

Runbook Step 6 from PLAN.md §9.

Read PLAN.md §3, §4.6 and §4.8 first.

1. `armorgate/policy.py`: `inspect_only` (always allow, set `would_have_blocked`) and `inspect_and_block` (block on any flag; redact instead when the only hits are sensitive-data hits and redacted text exists). Fail mode `closed` → a screener error blocks; `open` → allow and log the reason.
2. `armorgate/audit.py`: a JSONL writer that stores hashes and lengths by default, and raw text only when `ARMORGATE_AUDIT_LOG_TEXT=true`.
3. `armorgate/proxy.py` (FastAPI): `POST /v1/chat/completions` and `GET /healthz`, following the §3 flow. Extract the last user message and **each tool-role message separately**, screen the prompt stage, forward to the upstream, screen the response stage (assistant text + tool-call args), run the action guard on `tool_calls`, then audit. A block returns 200 with `finish_reason: "content_filter"` and the `x-armorgate-decision` header. `stream=true` → a clear 400.
4. Proxy tests with a mocked upstream (respx) and fake screeners: allow, block, redact, inspect-only, fail-open, fail-closed, action held for approval, and stream=true rejected.
5. `harness/run_e2e.py`: send scenarios through the proxy and record the final outcome per scenario.

**Checkpoint:** `pytest -q` is green. Then give me the exact commands for the fail-mode test (bad `MODEL_ARMOR_LOCATION` or a tiny timeout, under each fail mode) so I can run it live and record the results in `results/notes.md`.

$ARGUMENTS
