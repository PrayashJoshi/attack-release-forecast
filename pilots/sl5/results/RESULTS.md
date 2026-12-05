# SL5 pilot results (exploratory)

Freeze commit fc72f74a (FREEZE.json ts 2026-12-05T15:41:57Z). Test-writing calls began at 2026-12-05T15:46:04Z
(`results/calls_public/run_log.jsonl`). Scores: `results/score.json`, from `score.py` with no model calls.
Families: family 1 `deepseek-v4-flash`; family 2 `qwen3.5-397b` (served as `qwen3.5-397b-a17b-nvfp4`).
Wrong-spec set: 37 (28 mechanical, 9 open-model; 31 weaker, 3 stronger, 3 incomparable under the one-swap rule).
Each arm has 9 samples per family (3 clauses x 3 samples), 10 scenarios each, so 111 (sample, wrong spec) pairs.

## Go/no-go column

| Threshold | Value | Pass? |
|---|---|---|
| Positive control | 6/6 hand-checked scenarios agree with the reference specs | pass |
| kill_line (a) miss-rate gap (T0 - T1, need >= 10 points) | family 1: 44.1% vs 45.0%, gap -0.9 points; family 2: 34.2% vs 37.8%, gap -3.6 points | fail (both) |
| kill_line (b) unique T1 catches (need >= 1) | family 1: 1 (black_zone shrink_hops_2); family 2: 2 (airgap shrink_hops_3, dual_encryptors exc_management) | pass (both) |
| kill_line (c) false_alarm_guard (T1 <= T0 + 10 points) | family 1: 0.0% vs 0.0%; family 2: 2.2% vs 4.4% | pass (both) |
| kill_line overall | all three must hold | **no-go (both families)** |
| scenario_validity T0 / T1 (gold-consistent >= 50%) | family 1: 88.9% / 100%; family 2: 96.7% / 95.6% | pass (all four) |
| spec_validity (>= 60% parse) | family 1: 15/15 (100%); family 2: 14/15 (93.3%) | pass (both) |
| natural_faults (>= 15% weaker, not vacuous) | pooled 5/29 (17.2%); family 1: 2/15 (13.3%); family 2: 3/14 (21.4%) | pass pooled (verdict); family 1 fails per family |
| threat_source_coverage (>= 2 of 3 clauses with >= 3 techniques) | 3/3 (156, 20, 187 candidates); SC-7(10), SC-8(1), SC-7(21) have no CTID mappings | pass |
| Runner timebox | not applicable to this pilot | n/a |
| Evaluation mode | concrete: each scenario is a fully fixed instance, evaluated by Z3 simplification | n/a |

## Miss rates (gold-consistent scenarios only)

| Family / arm | Pooled | Mechanical (n=84) | Open-model (n=27) | Weaker (n=93) | Stronger (n=9) | Incomparable (n=9) | Validity | False alarms | Gold-consistent |
|---|---|---|---|---|---|---|---|---|---|
| family 1 / T0 | 44.1% | 35.7% | 70.4% | 47.3% | 22.2% | 33.3% | 88.9% | 0.0% | 88.9% |
| family 1 / T1 | 45.0% | 32.1% | 85.2% | 44.1% | 33.3% | 66.7% | 100% | 0.0% | 100% |
| family 2 / T0 | 34.2% | 31.0% | 44.4% | 36.6% | 44.4% | 0.0% | 98.9% | 2.2% | 96.7% |
| family 2 / T1 | 37.8% | 31.0% | 59.3% | 40.9% | 44.4% | 0.0% | 100% | 4.4% | 95.6% |

By clause (pooled miss rate, T0 -> T1): family 1 airgap 11.1% -> 18.5%, dual_encryptors 30.0% -> 43.3%,
black_zone 68.5% -> 59.3%; family 2 airgap 18.5% -> 11.1%, dual_encryptors 40.0% -> 30.0%, black_zone 38.9% -> 55.6%.

Caught by T0 in some sample and by no T1 sample: family 1 dual_encryptors exc_wireless; family 2 seven, six of them
black-zone specs that drop the "no protected information inside a black zone" condition (the mechanical
drop_own_holding and five natural specs). Never caught by any open-model sample: black_zone exc_external_holders.

## Notes on the data

- One family-1 T0 sample (black_zone, sample 2) returned `positive` as a malformed JSON string and no `negative`.
  The frozen rule retries only calls with no decodable arguments, so its 10 scenarios count as invalid and it
  misses all 18 black-zone wrong specs. Excluding that sample instead gives family 1 T0 a 33.3% miss rate, which
  widens T1's deficit to -11.7 points; the verdict does not change.
- One family-2 T0 sample (black_zone, sample 0) returned 6 positive scenarios; the sixth was cut (frozen 5+5 rule).
- One family-2 T0 airgap scenario was invalid (a link with the same node at both ends).
- Three calls failed and were rerun as fresh calls under the frozen rule (two transport errors after about 320 s,
  one `status_failed`); all three tries are in the logs.
- The answer key is self-written. Every natural weaker fault, and most of the T0-only catches in family 2, turn on
  one reading choice in the black-zone reference (no node inside a black zone holds protected information).

## Cost and time (open models, primary key slot)

| Stage | Calls | Input tokens | Output tokens (incl. reasoning) | Cost (USD) | Wall time |
|---|---|---|---|---|---|
| Family-2 probe | 1 | 282 | 69 | 0.0004 | 3 s |
| Spec writing | 30 | 36,820 | 61,584 | 0.0975 | 15:33:05-15:36:55 UTC (3 min 50 s) |
| T0 + T1 | 39 (36 jobs) | 160,533 | 326,203 | 0.4797 | 15:46:04-16:00:50 UTC (14 min 46 s) |
| Total | 70 | 197,635 | 387,856 (282,948 reasoning) | 0.5776 | |

By family: family 1 $0.0342 in total, family 2 $0.5430.

## Raw logs

`results/calls/` holds the raw call logs (git-ignored). `results/calls_public/` holds copies with the opaque
`response_id` removed; `MANIFEST.json` lists the sha256 of each raw file.
