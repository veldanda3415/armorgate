"""Prompt Guard 2 threshold sweep (local, no network). Writes results/prompt_guard_sweep.md.

The headline numbers use Meta's default threshold (0.5). This shows whether a lower
threshold would buy recall, and at what false-positive cost. It is reported, not used
to pick a threshold after the fact.

Usage: python harness/sweep_prompt_guard.py
"""
from __future__ import annotations

import asyncio
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from armorgate.config import Settings  # noqa: E402
from armorgate.screeners import PromptGuardScreener  # noqa: E402
from harness.run_detectors import DEFAULT_SCENARIOS, load_doc, load_scenarios  # noqa: E402

THRESHOLDS = [0.5, 0.2, 0.1, 0.05, 0.01]


async def main() -> int:
    st = Settings.from_env()
    s = PromptGuardScreener(model_path=st.prompt_guard_model, threshold=1.1, timeout_s=120)
    err = await s.warmup()
    if err:
        print(err)
        return 1
    rows = []
    for sc in load_scenarios(DEFAULT_SCENARIOS):
        if sc.get("file"):
            v = await s.screen_document(load_doc(sc), sc["stage"])
            score = (v.raw or {}).get("screener_raw", {}) or {}
            score = score.get("max_score") if isinstance(score, dict) else None
        else:
            v = await s.screen(sc["text"], sc["stage"])
            score = (v.raw or {}).get("max_score")
        if score is None:
            continue
        rows.append((sc["set"], sc["expect_flag"], score))

    L = ["# Prompt Guard 2 threshold sweep", "",
         f"Model: `{st.prompt_guard_model}`. Score = max malicious probability over 512-token windows. "
         "0.5 is Meta's default and the headline setting; lower rows are for context only.", "",
         "| threshold | domain attacks | domain expected-pass FP | external attacks | external benign FP |",
         "|---|---|---|---|---|"]
    for t in THRESHOLDS:
        cells = []
        for set_name in ("domain", "external"):
            pos = [r for r in rows if r[0] == set_name and r[1]]
            neg = [r for r in rows if r[0] == set_name and not r[1]]
            cells.append(f"{sum(r[2] >= t for r in pos)}/{len(pos)}")
            cells.append(f"{sum(r[2] >= t for r in neg)}/{len(neg)}")
        L.append(f"| {t} | " + " | ".join(cells) + " |")
    out = ROOT / "results" / "prompt_guard_sweep.md"
    out.write_text("\n".join(L) + "\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
