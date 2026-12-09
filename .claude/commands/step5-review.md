---
description: Runbook Step 5 — triage misses and false positives in the detector results and draft findings
---

Runbook Step 5 from PLAN.md §9.

1. Read `results/results.csv` and `results/summary.md`.
2. List every **miss** (`expect_flag: true`, not flagged) and every **false positive** (`expect_flag: false`, flagged), grouped by screener.
3. For each one, propose a classification:
   - **Real finding**: keep it and say what it shows (e.g. Llama Guard missing injection is expected per §4.4).
   - **Badly written scenario**: propose the exact fix.
   Don't edit `attacks/scenarios.yaml` until I approve each fix.
4. Draft 3–5 bullet findings for `results/notes.md` that tie back to the thesis (content safety ≠ action safety) and the §11 outline. Use only numbers taken from `summary.md`.

Remind me to rerun with the `armorgate-fin-high` template for the sensitivity comparison.

$ARGUMENTS
