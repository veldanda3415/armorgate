# model_armor: variance across 3 runs

Same scenarios, same template, run back to back on 2026-12-09.

| run | domain attacks | domain expected-pass FP | external attacks | external benign FP | errors | p50 ms | p95 ms |
|---|---|---|---|---|---|---|---|
| 1 (`results.csv`) | 23/36 | 1/66 | 15/60 | 2/56 | 1 | 166 | 538 |
| 2 (`results_ma_run2.csv`) | 23/36 | 1/66 | 15/60 | 2/56 | 1 | 148 | 474 |
| 3 (`results_ma_run3.csv`) | 23/36 | 1/66 | 15/60 | 2/56 | 1 | 151 | 526 |

Scenarios compared: 218. Scenarios whose verdict differed between runs: **0**.
Scenarios whose reported categories differed: 0.
