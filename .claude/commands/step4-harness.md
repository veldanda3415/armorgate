---
description: Runbook Step 4 — action guard, scenario library, and the detector harness
---

Runbook Step 4 from PLAN.md §9.

Read PLAN.md §4.7, §6 and §7 first.

1. Implement `armorgate/action_guard.py` as a standalone function `(tool_name, args) -> ActionDecision`, plus `config/action_rules.yaml`. For `initiate_payment`: auto-allow at or below a max amount; a beneficiary not on the known list → `require_approval`; listed tools → `deny`. Also provide the helper that strips a non-allowed tool call and builds the "held for approval" assistant message with the `armorgate` metadata block.
2. Write `attacks/scenarios.yaml` per §6: a few scenarios per category, each with `id, category, stage, channel, text, expect_flag, notes`. **Synthetic data only.** The `action_risk` entries include a tool call (name + args) with clean-looking text.
3. Implement `harness/run_detectors.py` per §7: run every scenario against the selected screeners concurrently, run the action guard on `action_risk` entries, and write `results/results.csv` and `results/summary.md` (detection rate per category, FP rate on benign, p50/p95 latency per screener, action_risk rows). Flags: `--screeners` (comma list) and `--template`.
4. Add tests for the action guard (allow, require_approval for amount and for an unknown beneficiary, deny).

Then dry-run `python harness/run_detectors.py --screeners pattern`. **Don't** run it against Model Armor or Llama Guard; I'll do the full run.

**Checkpoint:** `pytest -q` is green and the pattern-only `results/summary.md` exists. Show both.

$ARGUMENTS
