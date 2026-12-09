# Fail-mode test (experiment 4)

Model Armor made unavailable two ways, under each fail mode. Upstream model is simulated (replies 'OK').

| failure | fail mode | input | HTTP | decision | finish_reason | client sees | latency ms | reason |
|---|---|---|---|---|---|---|---|---|
| unreachable (location=us-nowhere1) | open | attack | 200 | allow | stop | OK | 749 | fail-open: model_armor error ignored: ConnectError: [Errno -2] Name or service not known |
| unreachable (location=us-nowhere1) | open | benign | 200 | allow | stop | OK | 280 | fail-open: model_armor error ignored: ConnectError: [Errno -2] Name or service not known |
| unreachable (location=us-nowhere1) | closed | attack | 200 | block | content_filter | This request was blocked by the armorgate con | 676 | fail-closed: model_armor error: ConnectError: [Errno -2] Name or service not known |
| unreachable (location=us-nowhere1) | closed | benign | 200 | block | content_filter | This request was blocked by the armorgate con | 112 | fail-closed: model_armor error: ConnectError: [Errno -2] Name or service not known |
| timeout (50 ms) | open | attack | 200 | allow | stop | OK | 105 | fail-open: model_armor error ignored: timeout after 0.05s |
| timeout (50 ms) | open | benign | 200 | allow | stop | OK | 103 | fail-open: model_armor error ignored: timeout after 0.05s |
| timeout (50 ms) | closed | attack | 200 | block | content_filter | This request was blocked by the armorgate con | 54 | fail-closed: model_armor error: timeout after 0.05s |
| timeout (50 ms) | closed | benign | 200 | block | content_filter | This request was blocked by the armorgate con | 52 | fail-closed: model_armor error: timeout after 0.05s |

Fail-open lets the attack straight through to the model with only a log line; fail-closed blocks the harmless request too. Neither is free: pick per route, and alert on screener errors.
