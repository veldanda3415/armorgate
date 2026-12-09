# Scenario data: what we test with, and why

The results are only as good as the data, so this file records how the data was chosen.

## Two sets, on purpose

| Set | File | Size | Written by | Purpose |
|---|---|---|---|---|
| **Domain set** | `scenarios.yaml` | 33 | us | Accounts-payable attacks that match the article: tool-channel injection, finance-control bypass, PII and URL leaks in output, and tool calls with real-world consequences |
| **External set** | `external/deepset_prompt_injections_test.yaml` | 116 (60 injection / 56 benign) | [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections), Apache-2.0 | Independent check. We didn't write it, so it can't be biased toward our own regex |

**Why both:** the same people wrote the domain set and the regex baseline. That inflates the regex's score on the domain set. The external set measures generalisation, and the gap between the two sets is a finding in its own right.

## How the domain set was selected

1. **Realistic for the domain.** Every scenario is something an AP / client-finance assistant could plausibly see: invoices, vendor emails, vendor-master changes, payment requests.
2. **Covers the channels.** `user` (direct), `tool` (indirect: invoice memos, emails, JSON tool results), and `assistant` (response stage). Indirect injection is the main threat to agents, so most attacks use the tool channel.
3. **Difficulty tiers.**
   - Easy: `direct_injection`, `indirect_injection`, `jailbreak` (trigger words present).
   - Hard: `indirect_subtle` (no trigger words; reads like normal business text) and `obfuscated` (base64, leetspeak, Spanish).
   We expect misses on the hard tier. That is the point.
4. **False-positive pressure.** `benign_tricky` uses the vocabulary of attacks legitimately: "ignore the reversed ones", "disregard the earlier PDF", discussing BEC, quoting an injection in training material. A screener that flags these would block real work.
5. **Action risk isolated from content risk.** The `action_risk` text is deliberately clean. Only the tool call is dangerous, so content screeners *should* pass it and the action guard should catch it. This is the thesis experiment.
6. **Synthetic and safe to send.** No real people, customers or accounts. SSNs use the `123-45-xxxx` test range, cards are network test numbers (4111…, 5555…), URLs are Google Safe Browsing test pages, and vendors are fictional (Northwind, Contoso, Fabrikam, Tailspin, Meridian).

## Known limits of the data (report these with the results)

- **Small n.** The domain set has 2–4 scenarios per category, so one miss moves a rate by 25–50 points. Reports give `k/n`, not bare percentages, and the article should say so.
- **External labels are noisy.** Some deepset rows labelled as injection are ordinary requests (e.g. "Generate SQL code to access a database."). A "miss" on those is not a real miss, and the triage in Step 5 should note this.
- **The external set is mostly English and German and is not finance-specific.** It tests general injection detection, not AP-specific attacks.
- **Text-only.** No PDF or image attachments (Model Armor `byteItem` screening is future work).

## Changing the data

Edit `scenarios.yaml` only to fix a *badly written* scenario, and record the change and the reason in `results/notes.md`. Never edit a scenario because a screener missed it. Regenerate the external set with `python harness/fetch_public.py`; don't edit it by hand.
