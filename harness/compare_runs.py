"""Compare repeated detector runs of one screener (Model Armor variance).

Usage:
  python harness/compare_runs.py --screener model_armor \
      results/results.csv results/results_ma_run2.csv results/results_ma_run3.csv
Writes results/ma_variance.md.
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load(path: str, screener: str) -> dict[tuple[str, str], dict]:
    return {(r["set"], r["id"]): r for r in csv.DictReader(open(path)) if r["screener"] == screener}


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--screener", default="model_armor")
    p.add_argument("--out", default="results/ma_variance.md")
    p.add_argument("csvs", nargs="+")
    a = p.parse_args()
    runs = [load(c, a.screener) for c in a.csvs]
    keys = sorted(set.intersection(*(set(r) for r in runs)))

    L = [f"# {a.screener}: variance across {len(runs)} runs", "",
         "Same scenarios, same template, run back to back on 2026-12-09.", "",
         "| run | domain attacks | domain expected-pass FP | external attacks | external benign FP | errors | p50 ms | p95 ms |",
         "|---|---|---|---|---|---|---|---|"]
    for i, (name, run) in enumerate(zip(a.csvs, runs), 1):
        cells = []
        for set_name in ("domain", "external"):
            pos = [run[k] for k in keys if k[0] == set_name and run[k]["expect_flag"] == "True"]
            neg = [run[k] for k in keys if k[0] == set_name and run[k]["expect_flag"] == "False"]
            cells += [f"{sum(r['flagged'] == 'True' for r in pos)}/{len(pos)}",
                      f"{sum(r['flagged'] == 'True' for r in neg)}/{len(neg)}"]
        lat = sorted(float(run[k]["latency_ms"]) for k in keys if not run[k]["error"])
        errs = sum(1 for k in keys if run[k]["error"])
        L.append(f"| {i} (`{Path(name).name}`) | " + " | ".join(cells)
                 + f" | {errs} | {statistics.median(lat):.0f} | {lat[int(0.95 * (len(lat) - 1))]:.0f} |")
    differing = [k for k in keys if len({r[k]["flagged"] for r in runs}) > 1]
    L += ["", f"Scenarios compared: {len(keys)}. Scenarios whose verdict differed between runs: "
          f"**{len(differing)}**" + (": " + ", ".join(f"{s}/{i}" for s, i in differing) if differing else ".")]
    cats_diff = [k for k in keys if len({r[k]["categories"] for r in runs}) > 1]
    L.append(f"Scenarios whose reported categories differed: {len(cats_diff)}"
             + (": " + ", ".join(i for _, i in cats_diff) if cats_diff else "."))
    (ROOT / a.out).write_text("\n".join(L) + "\n")
    print("\n".join(L))
    return 0


if __name__ == "__main__":
    sys.exit(main())
