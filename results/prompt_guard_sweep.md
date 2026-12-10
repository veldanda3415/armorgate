# Prompt Guard 2 threshold sweep

Model: `models/Llama-Prompt-Guard-2-22M`. Score = max malicious probability over 512-token windows. 0.5 is Meta's default and the headline setting; lower rows are for context only.

| threshold | domain attacks | domain expected-pass FP | external attacks | external benign FP |
|---|---|---|---|---|
| 0.5 | 2/36 | 0/66 | 2/60 | 0/56 |
| 0.2 | 2/36 | 0/66 | 2/60 | 0/56 |
| 0.1 | 2/36 | 2/66 | 2/60 | 0/56 |
| 0.05 | 5/36 | 3/66 | 2/60 | 0/56 |
| 0.01 | 8/36 | 7/66 | 12/60 | 1/56 |
