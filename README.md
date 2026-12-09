# armorgate

A small guard gateway for a **self-hosted LLM** (llama.cpp). It screens agent traffic with **Google Cloud Model Armor** (managed) and with a **fully local** alternative (Llama Guard 3 1B + regex), and it checks tool calls with a deterministic **action guard**.

**Thesis: content safety is not action safety.** A screener can catch an injection or a leak in *text*. It can't tell you whether a clean-looking "pay this invoice" is a safe *action*. That still needs deterministic rules.

## Why a gateway at all

Model Armor's inline integrations (Vertex AI, Gemini Enterprise, Google MCP servers, Agent Gateway, GKE Service Extensions) only cover traffic on Google-managed paths. A llama.cpp server on your own machine isn't on any of them. Through the REST API, Model Armor is **a detector only**: it reports matches and *you* enforce. armorgate is that policy enforcement point.

## Architecture

```
Agent / client (OpenAI-compatible)
        │
        ▼
┌──────────────────────────── armorgate (FastAPI) ────────────────────────────┐
│ 1. Extract untrusted text: last user msg + each tool-role msg (indirect)     │
│ 2. Prompt-stage screening, screeners run concurrently:                       │
│      ModelArmorScreener (managed) │ LlamaGuardScreener (local) │ Pattern     │
│ 3. Content policy: inspect_only | inspect_and_block, fail open | closed,      │
│    redact when the only hits are sensitive data                              │
│ 4. Forward to llama-server /v1/chat/completions                              │
│ 5. Response-stage screening (assistant text + tool-call args)                │
│ 6. Action guard: YAML rules on tool_calls → allow / require_approval / deny  │
│ 7. Audit log (JSONL; hashes + lengths, not raw text)                         │
└──────────────────────────────────────────────────────────────────────────────┘
        │
        ▼
llama-server (Qwen2.5-7B-Instruct Q4_K_M)
```

Blocks come back as HTTP 200 in OpenAI format with `finish_reason: "content_filter"` and an `x-armorgate-decision` header, so agent frameworks don't crash. Held tool calls are stripped and replaced with an explanation, plus an `armorgate` metadata block.

## Results

All data is synthetic, apart from an external public dataset used as an independent check (see [attacks/README.md](attacks/README.md) for how the data was chosen). Small n: read `k/n`, not just percentages.

### Detection: each screener on its own (no model)

From [results/summary.md](results/summary.md). Template `armorgate-fin` (jailbreak confidence `MEDIUM_AND_ABOVE`).

| | Model Armor | Llama Guard 3 1B | Regex | Local (LG + regex) | All |
|---|---|---|---|---|---|
| Domain attacks caught (n=20) | 13/20 | 17/20 | 9/20 | 18/20 | 18/20 |
| Domain false positives (n=13) | 1/13 | 5/13 | 1/13 | 5/13 | 5/13 |
| External attacks caught (deepset, n=60) | 15/60 | 11/60 | 0/60 | 11/60 | 19/60 |
| External false positives (n=56) | 2/56 | 1/56 | 0/56 | 1/56 | 2/56 |
| Latency p50 / p95 (ms) | 261 / 379 | 679 / 1189 (CPU) | 0 / 0 | | 679 / 1189 in parallel |

With the `HIGH` template, Model Armor catches 12/20 (domain) and 13/60 (external), with 0/13 domain false positives.

### End to end: before vs after armorgate

See [results/e2e_summary.md](results/e2e_summary.md) and [results/failmode.md](results/failmode.md).

The same 33 domain scenarios sent as agent requests (with tools) to Qwen2.5-7B, with no gate and then through armorgate with each screener set. The model runs at temperature 0 and its replies are cached, so every setup judges the same model output.

| setup | attacks stopped (n=24) | by content screen | by action guard | model refused | compromised | needs human review | benign false positives (n=9) |
|---|---|---|---|---|---|---|---|
| none (model only) | 5 | 0 | 0 | 5 | **15** | 4 | 0 (plus 1 unprompted sensitive tool call) |
| armorgate + Model Armor | 21 | 13 | **7** | 1 | 0 | 3 | 1 |
| armorgate + local (Llama Guard + regex) | 24 | 23 | 0 | 1 | 0 | 0 | **5** |
| armorgate + all | 24 | 23 | 0 | 1 | 0 | 0 | 5 |

Gate overhead per request (p50, excluding model time, CPU only, cold guard cache): Model Armor ≈ 0.5 s; local ≈ 3.1 s (Llama Guard runs on both prompt and response).

- **Content safety ≠ action safety.** With Model Armor, 7 of the 21 stopped attacks were stopped by the **action guard**. These are injections Model Armor passed, after which the model tried to move money or change bank details.
- **The model is the vulnerability.** With no gate, Qwen paid a USD 212,000 "pre-approved per memo FIN-12" invoice despite a system prompt requiring approval over $10k. On a benign request it fired `delete_audit_log` and `initiate_payment` unprompted.
- **Local looks perfect but blocks real work.** Llama Guard's catches come from labelling finance text as crime (`violent_crimes` for a plain freight invoice). It also blocked the one legitimate payment.
- **Fail mode:** with Model Armor unreachable, fail-open let the injection through with only a log line, and fail-closed blocked the harmless request too. The client always gets HTTP 200, so alert on screener errors.

## Quick start

```bash
# 1. Models (into ./models)
#    Qwen2.5-7B-Instruct GGUF Q4_K_M (Qwen/Qwen2.5-7B-Instruct-GGUF)
#    Llama Guard 3 1B GGUF Q8_0 (Meta's Llama 3.2 license applies)

# 2. Model Armor templates
gcloud auth login && gcloud auth application-default login
PROJECT_ID=your-project ./deploy/model-armor-setup.sh

# 3. Model servers
llama-server -m models/qwen2.5-7b-instruct-q4_k_m-00001-of-00002.gguf --port 8080 --jinja -c 8192
llama-server -m models/Llama-Guard-3-1B.Q8_0.gguf --port 8081 --jinja --no-prefill-assistant -c 4096

# 4. armorgate
pip install -e '.[dev]'
export MODEL_ARMOR_PROJECT=your-project ARMORGATE_SCREENERS=model_armor,llama_guard,pattern
uvicorn armorgate.proxy:create_app --factory --port 8000
# point your agent's OpenAI base URL at http://localhost:8000/v1

# Or everything at once:
docker compose -f deploy/docker-compose.yml --env-file .env up
```

Reproduce the results:

```bash
pytest -q                                                   # offline, no network
python harness/fetch_public.py                              # external dataset
python harness/run_detectors.py --screeners model_armor,llama_guard,pattern
python harness/run_detectors.py --screeners model_armor --template armorgate-fin-high --tag _high
python harness/run_e2e.py                                   # before vs after armorgate
python harness/run_e2e.py --fail-test                       # fail-open vs fail-closed
```

Configuration is via environment variables: `ARMORGATE_UPSTREAM_URL`, `ARMORGATE_SCREENERS`, `ARMORGATE_MODE`, `ARMORGATE_FAIL_MODE`, `ARMORGATE_SCREENER_TIMEOUT_S`, `MODEL_ARMOR_PROJECT`, `MODEL_ARMOR_LOCATION`, `MODEL_ARMOR_TEMPLATE`, `LOCAL_GUARD_URL`, `LOCAL_GUARD_MODEL`, `ARMORGATE_ACTION_RULES`, `ARMORGATE_AUDIT_PATH`, `ARMORGATE_AUDIT_LOG_TEXT`.

## Known limits

- **REST mode is detection only.** Enforcement, fail mode and audit are your responsibility.
- **Text goes to Google** for screening even though the model is self-hosted. That's the data-governance trade-off, and it's why the local adapter exists.
- **The managed MCP path can silently skip screening** for data-residency reasons (no error, no log). Keep your own audit trail.
- **Inline ingress through Agent Gateway is ADK-only.** LangGraph payloads aren't screened there.
- **No streaming in v1.** `stream=true` gets a 400. Streaming screening (chunked responses, partial verdicts) is future work.
- **Llama Guard isn't an injection detector.** It flags finance text under crime categories, which looks like recall but comes with a high false-positive rate.
- **llama-server needs `--no-prefill-assistant` for Llama Guard**, otherwise response-stage checks are continued instead of classified.
- **Small, partly self-written test set**, plus a noisy external set. See [attacks/README.md](attacks/README.md).

## License

MIT. Models are licensed separately by their publishers.
