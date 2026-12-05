# Pilot: threat-informed test scenarios for SL5 network clauses (exploratory)

Question: when a model writes test scenarios for a formalised security requirement, do scenarios written with
cited attack-path descriptions (arm T1) catch more wrong specifications than scenarios written from the
requirement alone (arm T0)? Same model, same scenario count (5 allowed + 5 forbidden per sample), with a
false-alarm guard. Exploratory: it shows direction, not significance.

The T0 arm ports the test-generation method of Cunha & Macedo, "Validating Formal Specifications with
LLM-generated Test Cases" (FM 2026, arXiv 2510.23350; harness github.com/haslab/Alloy-LLM-Testing, commit
1bc4409e). The port is described at the top of `prompts.py`.

## Files

| File | Role |
|---|---|
| `schema.py` | Bounded network model in Z3-Python (facility, supplier, zone, node, encryptor, link; interface types data/management; media copper/fiber/wireless); the spec API; JSON valuation check |
| `specs.py` | Clause text and page, reference specs, mechanical weakenings (declared operators), restricted spec loader |
| `solver.py` | Equivalence, weaker/stronger, one-swap bundle relation, vacuity |
| `controls.py` | Positive control: hand-checked allowed and forbidden scenario per clause |
| `attack_paths.py` -> `attack_paths.json` | ATT&CK techniques per clause from the MITRE CTID NIST 800-53 rev5 -> ATT&CK 16.1 mappings, BM25 rule, all candidate scores |
| `prompts.py` | Spec-writing prompt; ported scenario-writing prompt (T0) and its threat block (T1) |
| `harness.py` | Logged model calls (spec writing; T0 and T1) |
| `build_wrongspecs.py` -> `wrong_specs.json` | Frozen wrong-spec set: mechanical weakenings and natural specs, solver-filtered |
| `score.py` -> `results/score.json` | Validity, false alarms, gold-consistent rate, miss rates, unique catches, thresholds |
| `freeze.py` -> `FREEZE.json` | sha256 of every frozen file and a UTC timestamp |
| `results/calls/*.jsonl` | One line per model call (ISO 8601 `ts`, model id, prompt hashes, tokens, cost, wall time, raw output) |

Raw downloads (git-ignored, hashes in `attack_paths.json` and `FREEZE.json`): the CTID mapping file
(mappings-explorer commit 69c2e8e0) and ATT&CK Enterprise 16.1 STIX (attack-stix-data commit a8db2f52).

## Reproduce

```
cd pilots/sl5
uv run --with z3-solver python controls.py
uv run --with z3-solver python attack_paths.py
uv run --with z3-solver python harness.py specs
uv run --with z3-solver python build_wrongspecs.py
uv run python freeze.py
uv run --with z3-solver python harness.py tests --freeze-commit <sha>
uv run --with z3-solver python score.py   # raw logs in results/calls/ are git-ignored; see results/calls_public/
```

## Source and deviations

- Clause text is cited from the SL5 Standard release 0.1.4 (updated December 3, 2026) with that file's page
  numbers (13, 14, 20). The clause wording is identical to release 0.1.3, where the same text sits one page
  earlier.
- Deviations from the pre-registered design: temperature 0.7 for all calls (the design set none); each sample is
  scored on exactly 5 positive and 5 negative scenarios (extras cut, missing ones invalid), a rule added before the
  freeze; encryptor ids in the worked examples are `Enc1`/`Enc2`; the full BM25 candidate list in
  `attack_paths.json` omits technique names (ids and scores remain).
- Results and the go/no-go column: `results/RESULTS.md`.

## Scope limits

- The answer key is reference specs written for this pilot (disclosed reading choices in `specs.py`), not an
  external gold standard.
- Equivalence and weaker/stronger are decided within the scope bounds (3 facilities, 3 suppliers, 4 zones,
  6 nodes, 4 encryptors, 6 links).
- An attack path the schema cannot express (for example DNS reconnaissance or sensor tampering) is a scope
  limit of the schema, not a weakened spec.
