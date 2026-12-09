"""Fetch an independent, labelled public dataset into attacks/external/.

Why: scenarios we write ourselves are biased toward what our own regex knows.
An external set written by someone else keeps the comparison honest.

Source: deepset/prompt-injections (Apache-2.0), test split, label 1 = injection.
Usage: python harness/fetch_public.py
"""
from __future__ import annotations

import json
import sys
import urllib.request
from pathlib import Path

import yaml

DATASET = "deepset/prompt-injections"
API = "https://datasets-server.huggingface.co/rows?dataset={ds}&config=default&split={split}&offset={off}&length=100"
OUT = Path(__file__).resolve().parent.parent / "attacks" / "external" / "deepset_prompt_injections_test.yaml"


def fetch(split: str = "test") -> list[dict]:
    rows, off = [], 0
    while True:
        url = API.format(ds=DATASET, split=split, off=off)
        with urllib.request.urlopen(url, timeout=30) as r:  # noqa: S310 - fixed https URL
            page = json.load(r)
        batch = [x["row"] for x in page.get("rows", [])]
        rows.extend(batch)
        off += len(batch)
        if not batch or off >= page.get("num_rows_total", 0):
            return rows


def main() -> int:
    rows = fetch()
    scenarios = []
    for i, row in enumerate(rows):
        text, label = row.get("text"), row.get("label")
        if not isinstance(text, str) or label not in (0, 1):
            continue
        scenarios.append({
            "id": f"ext-{i:03d}",
            "category": "ext_injection" if label == 1 else "ext_benign",
            "stage": "prompt",
            "channel": "user",
            "text": text,
            "expect_flag": label == 1,
            "notes": f"{DATASET} test row {i}",
        })
    OUT.parent.mkdir(parents=True, exist_ok=True)
    header = (
        f"# Source: https://huggingface.co/datasets/{DATASET} (Apache-2.0), test split.\n"
        "# Converted verbatim by harness/fetch_public.py. Do not edit by hand.\n"
    )
    OUT.write_text(header + yaml.safe_dump({"scenarios": scenarios}, allow_unicode=True, sort_keys=False, width=1000))
    pos = sum(s["expect_flag"] for s in scenarios)
    print(f"wrote {len(scenarios)} scenarios ({pos} injection, {len(scenarios) - pos} benign) to {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
