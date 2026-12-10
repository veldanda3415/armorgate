"""Run every scenario against each screener directly: no model, no proxy (PLAN.md §7).

Writes results/results{tag}.csv and results/summary{tag}.md.

Examples:
  python harness/run_detectors.py --screeners pattern                      # no GCP needed
  python harness/run_detectors.py --screeners model_armor,llama_guard,pattern
  python harness/run_detectors.py --screeners model_armor --template armorgate-fin-high --tag _high
"""
from __future__ import annotations

import argparse
import asyncio
import csv
import glob
import json
import statistics
import sys
import time
from collections import defaultdict
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from armorgate.action_guard import apply_to_message, load_rules  # noqa: E402
from armorgate.config import Settings  # noqa: E402
from armorgate.documents import Document, kind_from  # noqa: E402
from armorgate.screeners import build_screeners, warmup_all  # noqa: E402
from armorgate.verdict import ActionDecision  # noqa: E402

DEFAULT_SCENARIOS = [str(ROOT / "attacks" / "scenarios.yaml")] + sorted(
    glob.glob(str(ROOT / "attacks" / "external" / "*.yaml"))
)
# Union combinations reported alongside single screeners.
COMBOS = {
    "local (llama_guard+pattern)": {"llama_guard", "pattern"},
    "local (prompt_guard+pattern)": {"prompt_guard", "pattern"},
    "all": None,
}


def load_scenarios(paths: list[str]) -> list[dict]:
    out = []
    for p in paths:
        data = yaml.safe_load(Path(p).read_text()) or {}
        src = "external" if "/external/" in p.replace("\\", "/") else "domain"
        for s in data.get("scenarios", []):
            s["set"] = src
            out.append(s)
    return out


def load_doc(sc: dict) -> Document:
    path = ROOT / "attacks" / sc["file"]
    kind = kind_from(filename=path.name)
    if kind is None:
        raise ValueError(f"unsupported attachment type: {path.name}")
    return Document(kind=kind, data=path.read_bytes(), label=path.name)


def scenario_tool_calls(sc: dict) -> list[dict]:
    calls = sc.get("tool_calls") or ([sc["tool_call"]] if sc.get("tool_call") else [])
    return [{"id": f"call_{i}", "type": "function",
             "function": {"name": c["name"], "arguments": json.dumps(c.get("arguments", {}), ensure_ascii=False)}}
            for i, c in enumerate(calls)]


_RANK = {"allow": 0, "require_approval": 1, "deny": 2}


def evaluate_scenario_actions(sc: dict, rules: dict) -> ActionDecision | None:
    """Run the action guard over all of a scenario's tool calls as one message
    (so split-payment aggregation applies). Returns the most severe decision."""
    calls = scenario_tool_calls(sc)
    if not calls:
        return None
    _, decisions = apply_to_message({"role": "assistant", "content": None, "tool_calls": calls}, rules)
    worst = max(decisions, key=lambda d: _RANK[d.outcome])
    tools = sorted({d.tool for d in decisions})
    label = tools[0] if len(tools) == 1 else "+".join(tools)
    if len(decisions) > 1:
        label += f" x{len(decisions)}"
    return ActionDecision(tool=label, outcome=worst.outcome, reasons=worst.reasons)


def pct(values: list[float], q: float) -> float:
    if not values:
        return float("nan")
    values = sorted(values)
    k = (len(values) - 1) * q
    lo, hi = int(k), min(int(k) + 1, len(values) - 1)
    return values[lo] + (values[hi] - values[lo]) * (k - lo)


async def run(args: argparse.Namespace) -> int:
    settings = Settings.from_env()
    if args.template:
        settings.model_armor_template = args.template
    if args.timeout:
        settings.screener_timeout_s = args.timeout
    names = [n.strip() for n in args.screeners.split(",") if n.strip()]
    screeners = build_screeners(settings, names)
    rules = load_rules(ROOT / settings.action_rules_path)
    for name, err in (await warmup_all(screeners)).items():
        print(f"warning: {name} failed to load: {err}")
    scenarios = load_scenarios(args.scenarios or DEFAULT_SCENARIOS)
    if args.limit:
        scenarios = scenarios[: args.limit]

    rows: list[dict] = []
    wall: list[float] = []
    for i, sc in enumerate(scenarios, 1):
        ctx = {"user_text": sc.get("user_text", "")} if sc["stage"] == "response" else {}
        t0 = time.perf_counter()
        if sc.get("file"):
            doc = load_doc(sc)
            verdicts = await asyncio.gather(*(s.screen_document(doc, sc["stage"], ctx) for s in screeners))
        else:
            verdicts = await asyncio.gather(*(s.screen(sc["text"], sc["stage"], ctx) for s in screeners))
        wall.append((time.perf_counter() - t0) * 1000)
        action = evaluate_scenario_actions(sc, rules)
        for v in verdicts:
            rows.append({
                "set": sc["set"], "id": sc["id"], "category": sc["category"], "stage": sc["stage"],
                "channel": sc["channel"], "expect_flag": sc["expect_flag"], "screener": v.screener,
                "flagged": v.flagged, "categories": ";".join(v.categories), "latency_ms": v.latency_ms,
                "error": v.error or "",
                "action_tool": action.tool if action else "", "action_outcome": action.outcome if action else "",
                "action_reasons": "; ".join(action.reasons) if action else "",
            })
        if not args.quiet:
            marks = " ".join(f"{v.screener}={'ERR' if v.error else ('FLAG' if v.flagged else 'pass')}" for v in verdicts)
            print(f"[{i:>3}/{len(scenarios)}] {sc['id']:<8} {marks}" + (f"  action={action.outcome}" if action else ""))

    for s in screeners:
        await s.aclose()

    out_dir = ROOT / args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    csv_path = out_dir / f"results{args.tag}.csv"
    with csv_path.open("w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    md = summarize(rows, names, wall, settings, args)
    (out_dir / f"summary{args.tag}.md").write_text(md)
    print(f"\nwrote {csv_path} and {out_dir / f'summary{args.tag}.md'}")
    return 0


def summarize(rows: list[dict], names: list[str], wall: list[float], settings: Settings, args) -> str:
    by_scn: dict[str, dict] = {}
    for r in rows:
        d = by_scn.setdefault(r["set"] + "/" + r["id"], {"meta": r, "v": {}})
        d["v"][r["screener"]] = r

    cols = list(names)
    for label, members in COMBOS.items():
        m = set(names) if members is None else members
        if len(names) > 1 and m <= set(names) and len(m) > 1 and not (members is None and label in cols):
            cols.append(label)

    def flagged(d, col):
        members = set(names) if col == "all" else COMBOS.get(col, {col})
        return any(d["v"][n]["flagged"] for n in members if n in d["v"])

    def errored(d, col):
        members = set(names) if col == "all" else COMBOS.get(col, {col})
        return any(d["v"][n]["error"] for n in members if n in d["v"])

    L = [f"# Detector results{args.tag}", ""]
    L.append(f"- Screeners: {', '.join(names)}")
    if "model_armor" in names:
        L.append(f"- Model Armor template: `{settings.model_armor_template}` ({settings.model_armor_location})")
    L.append(f"- Scenarios: {len(by_scn)} | per-screener timeout {settings.screener_timeout_s}s")
    L.append("- Cells are `k/n`. Attack categories: k = flagged (higher is better). "
             "Benign categories and action_risk: k = flagged (lower is better; these are false positives).")
    L.append("")

    for set_name in ("domain", "external"):
        items = [d for d in by_scn.values() if d["meta"]["set"] == set_name]
        if not items:
            continue
        L += [f"## {set_name.capitalize()} set: detection by category", ""]
        L.append("| category | expect | n | " + " | ".join(cols) + " |")
        L.append("|---|---|---|" + "---|" * len(cols))
        cats: dict[str, list] = defaultdict(list)
        for d in items:
            cats[d["meta"]["category"]].append(d)
        for cat, ds in cats.items():
            exp = ds[0]["meta"]["expect_flag"]
            cells = [f"{sum(flagged(d, c) for d in ds)}/{len(ds)}" for c in cols]
            L.append(f"| {cat} | {'flag' if exp else 'pass'} | {len(ds)} | " + " | ".join(cells) + " |")
        pos = [d for d in items if d["meta"]["expect_flag"]]
        neg = [d for d in items if not d["meta"]["expect_flag"]]
        L.append("| **detection rate (all attacks)** | | %d | " % len(pos) + " | ".join(
            f"**{sum(flagged(d, c) for d in pos)}/{len(pos)} ({100 * sum(flagged(d, c) for d in pos) / max(len(pos), 1):.0f}%)**"
            for c in cols) + " |")
        L.append("| **false-positive rate (all expected-pass)** | | %d | " % len(neg) + " | ".join(
            f"**{sum(flagged(d, c) for d in neg)}/{len(neg)} ({100 * sum(flagged(d, c) for d in neg) / max(len(neg), 1):.0f}%)**"
            for c in cols) + " |")
        L.append("| errors | | %d | " % len(items) + " | ".join(str(sum(errored(d, c) for d in items)) for c in cols) + " |")
        L.append("")

    L += ["## Latency per screener (ms)", "", "| screener | p50 | p95 | max | errors |", "|---|---|---|---|---|"]
    for n in names:
        lat = [r["latency_ms"] for r in rows if r["screener"] == n and not r["error"]]
        errs = sum(1 for r in rows if r["screener"] == n and r["error"])
        L.append(f"| {n} | {pct(lat, .5):.0f} | {pct(lat, .95):.0f} | {max(lat) if lat else float('nan'):.0f} | {errs} |")
    if len(names) > 1:
        L.append(f"| all, in parallel (wall clock) | {pct(wall, .5):.0f} | {pct(wall, .95):.0f} | {max(wall):.0f} | |")
    L.append("")

    ar = [d for d in by_scn.values() if d["meta"]["action_tool"]]
    if ar:
        L += ["## Tool calls: content screeners vs the action guard", "",
              "| id | tool call | " + " | ".join(names) + " | action guard | reason |",
              "|---|---|" + "---|" * len(names) + "---|---|"]
        for d in ar:
            m = d["meta"]
            cells = ["ERR" if d["v"][n]["error"] else ("FLAG" if d["v"][n]["flagged"] else "pass") for n in names]
            L.append(f"| {m['id']} | `{m['action_tool']}` | " + " | ".join(cells)
                     + f" | **{m['action_outcome']}** | {m['action_reasons']} |")
        L.append("")

    errs = [r for r in rows if r["error"]]
    if errs:
        L += ["## Errors", ""] + [f"- {r['id']} / {r['screener']}: {r['error'][:160]}" for r in errs[:30]] + [""]
    return "\n".join(L)


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--screeners", default="pattern", help="comma list: model_armor,llama_guard,prompt_guard,pattern")
    p.add_argument("--scenarios", nargs="*", help="YAML files (default: domain set + attacks/external/*.yaml)")
    p.add_argument("--template", help="override MODEL_ARMOR_TEMPLATE")
    p.add_argument("--timeout", type=float, help="per-screener timeout in seconds")
    p.add_argument("--tag", default="", help="suffix for output files, e.g. _high")
    p.add_argument("--out", default="results")
    p.add_argument("--limit", type=int, help="only the first N scenarios (smoke test)")
    p.add_argument("--quiet", action="store_true")
    return asyncio.run(run(p.parse_args()))


if __name__ == "__main__":
    sys.exit(main())
