---
description: Verify a runbook step's checkpoint from PLAN.md §9 (usage — /checkpoint 4)
argument-hint: <step number>
---

Check whether the ✅ checkpoint for runbook Step $ARGUMENTS in PLAN.md §9 passes.

- Read that step's checkpoint line in PLAN.md.
- Check it with evidence: run `pytest -q`, confirm the expected files exist (e.g. `results/summary.md`, `results/notes.md`, fixtures), and confirm each component that step requires is implemented as §4 specifies, not stubbed.
- Don't make live calls to Model Armor or llama-servers. If the checkpoint needs them, say what I need to run manually.

Report **PASS** or **FAIL**, with a short list of what's missing or broken. Don't fix anything unless I ask.
