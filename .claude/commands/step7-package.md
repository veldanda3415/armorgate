---
description: Runbook Step 7 — Docker, compose, env example, gitignore, license, README
---

Runbook Step 7 from PLAN.md §9.

Read PLAN.md §3, §8 and §10 first.

1. `deploy/Dockerfile` for armorgate. `deploy/docker-compose.yml` with three services: the main llama-server (Qwen2.5-7B, :8080), the guard llama-server (Llama Guard 3 1B, :8081), both using `ghcr.io/ggml-org/llama.cpp:server` with `--jinja` and `./models` mounted, plus armorgate with ADC credentials mounted and `GOOGLE_APPLICATION_CREDENTIALS` set.
2. `deploy/model-armor-setup.sh` from §5, with both templates (`armorgate-fin` and `armorgate-fin-high`) and `PROJECT_ID` taken from the environment.
3. `.env.example` listing every §4.9 var with placeholder values (no real project IDs). `.gitignore`: `models/`, `.env`, `*credentials*.json`, `results/*.jsonl`, plus the usual Python entries. `LICENSE` (MIT).
4. `README.md`: what it is, the §3 architecture diagram, quick start, a results table **copied from `results/summary.md`** (leave a placeholder if it doesn't exist yet; never invent numbers), and the known limits from §10.

Finally, scan the repo for credentials, real project IDs and audit logs containing text, and report what you find.

$ARGUMENTS
