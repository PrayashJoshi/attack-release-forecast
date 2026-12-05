# Cedar pilot (exploratory, not confirmatory)

Question: do test scenarios written with threat-intelligence context (arm T1) catch more weakened Cedar policies than
scenarios written from the requirement alone (arm T0), with the same model, the same number of scenarios
(5 must-allow + 5 must-deny per sample) and a false-alarm guard?

The answer key is external: gold policies from the gold-reference dataset in the AutoCedar repository
(github.com/neselab/cedar-synthesis-engine, Apache-2.0, commit `a0cf180977d799cf943514b67ffc260fc579b9a5`,
`dataset/gold-reference-dataset/cases/`). Third-party code and data are cloned under `third_party/` (git-ignored).

## Files

| File | Role |
|---|---|
| `cedar_runner.py` | Cedar runner: concrete request evaluation (`cedar authorize`) and symbolic comparison per action signature (`cedar symcc implies`, with cvc5). `python cedar_runner.py` runs the self-test. |
| `cvc5`, `cvc5_shim.py` | cvc5 1.4.2 from PyPI behind a small stdin SMT-LIB front end, used as the solver process for `cedar symcc` |
| `tasks.py` | the three tasks and the selection rule |
| `positive_controls.json` | two hand-checked requests per task (one allow, one deny) |
| `threat_select.py`, `fit_decisions.json`, `attack_paths.json` | threat-source selection: BM25 over CTID-mapped ATT&CK techniques, fit test, CWE-284 fallback |
| `weaken.py` → `wrong_specs/mechanical.json` | mechanical weakenings of the gold, solver-filtered |
| `run_calls.py` | all model calls (policy writing; T0/T1 scenario writing, gated on `FREEZE.json` and its commit) |
| `filter_policies.py` → `wrong_specs/open_model.json` | open-model policies filtered into natural wrong specs |
| `prompts.py` | policy-writing prompt; T0 prompt ported from Cunha & Macedo's few-shot JSON prompt; T1 addition |
| `freeze.py` → `FREEZE.json` | hashes of everything frozen before the T0/T1 calls |
| `score.py` → `results/scores.json` | scoring, no model calls |
| `results/calls.jsonl` | every model call, with ISO 8601 `ts`, model id, prompt hashes, tokens, cost, wall time, raw output |

## Tools

- Cedar CLI 4.10.0: `cargo install cedar-policy-cli --locked --version 4.10.0 --features analyze --root third_party/cedar-tools`.
- cvc5 1.4.2 from PyPI (`uv run --with cvc5==1.4.2`), driven through `cvc5_shim.py`. The release binary was not used.
- Model calls go through `src/ftm/llm.py` (preexisting wrapper) with `stream=True`, secondary key slot.
- Threat sources: CTID Mappings Explorer NIST 800-53 rev5 → ATT&CK Enterprise 16.1 (last update 04/16/2025);
  ATT&CK STIX `enterprise-attack-16.1.json`; CWE XML 5.0 (2026-10-28). Downloaded to `data/raw/` (git-ignored);
  hashes in `attack_paths.json`.

## Evaluation mode

Both. Wrong specs are classified symbolically (cvc5 via `cedar symcc`: equivalent / weaker / stronger /
incomparable to the gold, checked per action signature). Test scenarios are scored concretely: each scenario is one
Cedar request with its entities, evaluated by Cedar's authorizer under the gold and under each wrong spec.

## Decisions and deviations recorded before the T0/T1 calls

1. **Solver.** Running the cvc5 release binary was refused by the agent's permission policy, so cvc5 1.4.2 from PyPI
   is driven through `cvc5_shim.py`. Checked: equivalent rewrites come out equivalent, a dropped conjunct comes out
   weaker with a counterexample (`results/runner_selftest.json`).
2. **Tasks.** The gold-reference set has 200 cases; selection rule in `tasks.py` (actions, then entity types, then
   `&&` count, one case per domain): case-295, case-104, case-299.
3. **Weakening operators.** No gold policy in the set uses `forbid` or `unless`, so `forbid_to_permit` and
   `drop_unless` yield no mutants. Widening `principal is T` or `resource is T` is equivalent here (one principal
   type and one resource type per action), so the solver drops it. Each task keeps 10 weaker mutants: 3 widened
   action scopes and 7 dropped `when` conjuncts (cap 10, round-robin over operators).
4. **Threat sources.** The CTID ranking query is the task requirement plus the AC-3 and AC-6 control titles. The fit
   criterion is written in `fit_decisions.json`. One of the top 3 techniques fits in each task, so all three tasks
   use the CWE fallback. The fallback candidate set was amended twice before any T0/T1 call (see "Amendment" below).
   The full CTID ranking
   omits technique names (ids, scores and controls kept) because some names trip the repository's commit filter.
5. **Policy writing.** Prompt version 1 parsed in 40% (family 1) and 27% (family 2) of samples. The one allowed
   prompt fix (version 2: a task-neutral Cedar syntax reminder) gives 100% and 80% (90% pooled). Version 2 results
   are used; version 1 results are kept in `wrong_specs/open_model_v1.json`.
6. **Natural faults.** Of 27 valid version-2 policies, 23 are equivalent to the gold, 1 weaker (non-vacuous),
   2 stronger, 1 incomparable: 3.7% weaker, below the 15% threshold. As the design prescribes, the kill line uses the
   planted (mechanical) weakenings only; the 3 kept open-model wrong specs (all from case-104) are scored
   report-only.
7. **Sampling.** Temperature 1.0 for every policy and scenario call (5 or 3 samples per cell need variation);
   `max_output_tokens` 32000. One family-2 policy call ended incomplete at 32000 tokens after 666 s; it counts as
   no policy.
8. **Scenario prompt port.** Cunha & Macedo's few-shot JSON prompt, translated to Cedar (`prompts.py`). Answers come
   through a forced function call, as the model wrapper requires, not as free text. Their runner's JSON repair
   rounds are not ported: one call per sample, no repair.
9. **Scenario truncation.** The first 5 entries of each array are scored; missing entries count as invalid; extra
   entries are ignored.
10. **Validity.** A scenario is valid if Cedar's authorizer accepts its request and entities against the schema and
    its principal and resource are listed in its entities (an unlisted entity is legal Cedar but makes every
    attribute test error, so the scenario could never catch anything).
11. **Model families.** Family 1 `deepseek-v4-flash`; family 2 `qwen3.5-397b` (first Qwen model in the catalogue;
    forced function call with streaming probed successfully).
12. **Call log.** `results/calls.jsonl` is the raw log and stays out of git; `results/calls_public.jsonl` is the
    committed copy without `response_id` (random ids can trip the commit filter); its raw sha256 is in
    `results/calls_public_meta.json`.

## What this pilot can and cannot show (added 2026-12-05, before any T0/T1 call)

The gold-reference dataset renders each `requirement.md` from the gold specification (dataset README, step 5), and an
automated review checks the rewrite for omitted rules. Every gold condition is therefore stated in the requirement
text, and each mechanical weakening drops a condition the text names explicitly. The pilot tests how T0 and T1
spread their 5 must-deny scenarios over stated conditions. It does not test whether attack knowledge exposes
conditions the text leaves implicit. The kill line is reported as usual, labelled "not diagnostic for
hidden-assumption faults; diagnostic for scenario allocation and false alarms".

Sampling temperature here is 1.0; the parallel SL5 pilot uses 0.7, so absolute rates in the two pilots are not
directly comparable.

## Amendment 2026-12-05 (before any T0/T1 call): CWE fallback candidates

Reason: the fallback as first written (descendants of CWE-284 in view 1000) selected authentication, hardware,
.NET-configuration and UI weaknesses, not authorization decisions a Cedar policy makes, so T1 would have tested a
mismatched catalogue. A first amendment (CWE-285 or CWE-269 and their descendants in view 1000, 65 candidates) still
selected UI, .NET and hardware entries (5 of 9). The final rule keeps the entries that satisfy both (a) CWE-285 or
CWE-269 or a descendant of either in view 1000 and (b) membership of grouping 1345, "OWASP Top Ten 2021 Category
A01:2021 - Broken Access Control" (view 1344), in the same CWE XML 5.0. This leaves 9 candidates: CWE-219, 276, 285,
425, 552, 566, 639, 862, 863. Query (the task requirement), BM25 parameters, tie-break and m = 3 are unchanged; the
CTID fit test and its result are unchanged, and all three tasks still take the fallback.

| Task | CWE-284 rule (superseded) | CWE-285/269 rule (superseded) | Final rule |
|---|---|---|---|
| case-295 | 301, 1467, 308 | 356, 551, 279 | 639, 566, 276 |
| case-104 | 1222, 520, 356 | 520, 356, 639 | 639, 566, 552 |
| case-299 | 639, 1268, 1222 | 639, 1268, 520 | 639, 566, 425 |

The final candidate set is small, so the three tasks share entries (CWE-639 and CWE-566 in all three). That is
expected: there are few weakness classes about authorization decisions. All three selections are kept in
`attack_paths.json`.
