# attack-release-forecast

MITRE ATT&CK is a public catalogue of cyber attack techniques and the threat groups reported to use them. Each release adds techniques to known groups. Seeing only one release, can we forecast which techniques the next one will add to each group? This repository tests that on a time-ordered holdout: each model ranks the techniques a group does not yet have and is scored on the links that first appear in the next release.

**Main result.** A recency count (how many groups use a technique, with each link's weight decaying with its age, time constant two years) places on average 39.5% of a group's new techniques in its top 20. A plain popularity count places 34.2%. The difference is +0.052, 95% interval [+0.010, +0.107], over 43 episodes (one group in one release step) from 30 groups. The matrix factorization we tested, tuned only on earlier releases, shows no evidence of beating popularity.

**Main limit.** The gain is concentrated. Three of the 43 episodes supply 89% of it, and the two counts tie in 25. Without those three episodes the difference is +0.006 [-0.015, +0.029]. These releases had also been scored in exploratory work before the analysis plan was fixed.

**Read the report: [submission/main.pdf](submission/main.pdf).** Full result tables are in [forecast/results/summary.md](forecast/results/summary.md), and the benchmark is described in [forecast/bench/BENCHMARK_CARD.md](forecast/bench/BENCHMARK_CARD.md).

This is our submission to the Apart Research x SL5 Threat Intelligence & Threat Modelling sprint (Dec 4-6, 2026). The work is in `forecast/`. The folders under `pilots/` hold three earlier pilots that we closed. The report was submitted while this repository was private, so its text says the repository is private. The organisers have since approved publishing it.

## Status (2026-12-07)

The analysis plan, `forecast/FREEZE.md`, fixes three hypotheses (H1-H3) and three further analyses (arms A-C). It was committed in `15fd3e9` before arms A-C ran, and their results were committed in `095113d`. An earlier exploratory run of the same analysis had already scored these releases. The test windows are therefore not unseen data, and `FREEZE.md` says so. Changes made after the freeze are listed as dated amendments at the end of that file. The episodes, a scorer and the reference rankings are packaged as a benchmark in `forecast/bench/` (see Benchmark below). The report is in `submission/`.

## Setup

- **Releases.** The holdout uses 11 Enterprise ATT&CK releases, v10.1 to v20.0, in STIX format from MITRE's `attack-stix-data`. They give 10 transitions, t = 0..9. Hyperparameters are chosen at each transition using only earlier transitions, so t = 0..3 serve only as tuning history. The primary window is t = 4..9. The post-cutoff window, t = 6..9, contains only releases after the September 2024 snapshot of TIE (see Models). The CISA table and the data checks use four more releases (16.0, 18.0, 19.1 and 20.1).
- **Episodes.** An episode is one group in one transition. Its targets are the group's new links whose technique already existed at the earlier release and whose relationship was created on or after that release. Techniques the group already has are never ranked.
- **Metric and statistics.** The metric is Recall@20 per episode, averaged over episodes. Intervals are 95% bootstrap intervals that resample groups (B = 2000). Tests are two-sided Wilcoxon signed-rank tests on per-group means, Holm-corrected over H1-H3. The results table states each hypothesis as a question.
- **Models.**
  - TopTechniques (`TopTech` in the benchmark) counts the groups that use each technique.
  - RecExp2y is the same count with each link weighted by exp(-age / 2 years).
  - The tuned models are item-cosine similarity, weighted ALS and BPR. Each is tuned only on earlier transitions.
  - TIE is the Technique Inference Engine (MITRE Center for Threat-Informed Defense, commit `42542d30f4`), learned from 6,236 threat reports. We fit it once on those reports and never refit it on ATT&CK, so it stays frozen. It is scored two ways: by how many reports mention each technique (TIE_Top) and by its factorization (TIE_WMF).

## Results so far

The window is parent level, t = 4..9 (43 episodes, 30 groups), unless a row says otherwise. Brackets give the 95% interval. Full tables are in `forecast/results/summary.md`. H3 (arm B) splits TIE's gap into three terms. The corpus term compares TIE's report counts with ATT&CK popularity frozen at v15.1, the last release before TIE's snapshot. The staleness term compares that frozen popularity with current popularity. Both terms are scored on the techniques that TIE and ATT&CK share. The vocabulary term is the rest of the gap, caused by techniques TIE does not know.

| Question | Result |
|---|---|
| Does recency beat popularity? (H1) | Yes. RecExp2y scores 0.395 and TopTechniques 0.342: +0.052 [+0.010, +0.107], Holm p = 0.037. |
| Does a tuned factorization beat popularity? (H2) | There is no evidence that it does. Weighted ALS on groups, software and campaigns scores 0.304: -0.038 [-0.179, +0.077], Holm p = 0.578. |
| Why do TIE's report counts trail ATT&CK popularity on new releases? (H3, arm B; sub-technique level, t = 6..9, 23 episodes) | Mostly because of which reports TIE counts and because TIE counts reports rather than groups; the corpus term cannot separate the two. The gap of -0.088 splits into corpus -0.093 [-0.196, -0.025] (Holm p = 0.044), vocabulary +0.009 [+0.002, +0.017] and staleness -0.004 [-0.015, +0.007]. TIE's factorization still adds +0.092 [+0.019, +0.204] over its own report counts. |
| Does a random 20% split flatter factorization? (arm A) | Not shown. We measured weighted ALS's gain over popularity on the same 30 groups at v20.0. Under a random split the gain is larger than under time order by +0.120 [-0.003, +0.264]. The pre-set rule needs the lower bound above 0. |
| Does personalisation add anything over recency? (arm C) | A little. A blend of recency and item similarity, tuned on earlier releases, scores 0.408: +0.014 [+0.005, +0.025]. Giving the similarity term more weight for groups with more known techniques scores 0.395, +0.001 over recency. |

We also report one illustration and three sets of descriptive checks, which carry no hypothesis test:

- **CISA advisories** (`forecast/results/cisa_table.md`). We took 7 group advisories published after TIE's data cutoff. We scored each from the last ATT&CK release before it, against the techniques that the advisory names and the group did not yet have. At sub-technique level, TIE_Top scores 0.121 and TopTechniques 0.066. So at sub-technique level, report counts beat ATT&CK counts when the targets come from advisories, and lose to ATT&CK counts in H3, where the targets come from ATT&CK. At parent level the four models score between 0.24 and 0.31.
- **Post-hoc checks** (`forecast/results/posthoc_checks.md`). Descriptive, added after the freeze. The gains are concentrated: three of 43 episodes supply 89% of the H1 gain.
- **Metric checks** (`forecast/results/metric_stress.md`). Descriptive, added after the freeze. Recency's lead at Recall@10 and NDCG@20 stays above zero in every check. Its Recall@20 interval crosses zero in three checks. At Recall@50 popularity scores higher.
- **Data checks** (`forecast/results/data_checks.md`).
  - 10% of new post-cutoff sub-technique links (35 of 352) point to techniques outside TIE's vocabulary.
  - 7% of new parent links (27 of 382) come from batches, in which one release adds the same technique to 3 or more groups.
  - ATT&CK v20.1 adds no group-technique links, so no later release is left to test on.
  - H1 holds without batch links (+0.058 [+0.011, +0.112]). Leaving out one transition keeps the interval above zero in five of six cases; without 15.1 -> 16.1 it is +0.056 [-0.007, +0.140]. These checks were added after the freeze.
  - New links are recent reporting: the newest source a new link cites is a median 0.8 years older than the release that adds it (57% under 1 year).
  - Software entities are not tested. On the warm-up transitions, recency and popularity give the same Recall@20 for 85% of software entities at parent level.
  - ATT&CK Mobile and ICS are not tested. Under the same rules they give 2 and 0 group episodes in t = 4..9: those domains add new groups and software, not techniques to existing ones.

## Benchmark

`forecast/bench/` lets anyone score a technique ranker on the same episodes without the raw data or our pipeline. It holds the group episodes (parent and sub-technique), the CISA advisories, the top-50 rankings of TopTech, RecExp2y, TunedBlend, TIE_Top and TIE_WMF, and rankings from ATT&CK v20.1 written before v21 was published. Write one ranking per episode and run:

```bash
uv run python forecast/bench/score.py --episodes groups_parent --pred my_model.jsonl --against RecExp2y TunedBlend TopTech
```

The scorer reports Recall@10/20/50 and NDCG@20, with the same intervals and tests as the results above. `forecast/bench/tests/test_reproduce.py` checks that the shipped files reproduce this README's numbers. `forecast/bench/BENCHMARK_CARD.md` gives the episode rules, the windows, what was seen during exploration, and the limits. The files are derived from MITRE ATT&CK; `forecast/bench/NOTICE` carries MITRE's copyright and licence.

## Reproduce

You need Python 3.11 or later. The dependencies are in `pyproject.toml`; install them with `uv sync`. No script calls a language model.

```bash
uv run python forecast/fetch_data.py      # about 750 MB into data/raw/, checked against forecast/data_manifest.json
uv run python forecast/holdout.py         # time-ordered holdout and arms B and C (about 4 minutes on 8 cores)
uv run python forecast/random_split.py    # arm A (about 2 minutes)
uv run python forecast/analyze.py         # H1-H3 with Holm and the arm A estimate, written to summary.md
uv run python forecast/cisa_table.py      # CISA illustration (seconds)
uv run python forecast/data_checks.py     # data checks (seconds)
uv run python forecast/posthoc_checks.py  # descriptive checks added after the freeze (seconds)
uv run python forecast/bench/export_bench.py         # benchmark files; stops if any episode differs from the results above
uv run python forecast/bench/tests/test_reproduce.py # checks the benchmark files (no raw data needed)
uv run python forecast/metric_stress.py   # the same checks on every planned metric (seconds)
```

Outputs go to `forecast/results/`. Each script appends a start record and an end record to `run_log.jsonl`, with the time and the git commit. `fetch_data.py` downloads only the files that are missing and checks every file against its SHA-256. CISA pages can change when an advisory is revised. If a downloaded page differs from the one we scored, `fetch_data.py` reports a mismatch.

## Layout

| Path | Contents |
|---|---|
| `forecast/` | The submission: analysis plan (`FREEZE.md`), data manifest, scripts and results |
| `forecast/bench/` | Benchmark: episodes, scorer, reference rankings, forward forecast |
| `rq.md` | Research questions, motivation and limitations |
| `submission/` | Report (PDF and LaTeX source), figures and bibliography |
| `pilots/sl5/`, `pilots/cedar/`, `pilots/acse-eval/` | Closed pilots, each with its own README |
| `src/ftm/` | Logged model-call wrapper used by the pilots |
| `data/raw/` | Downloads (git-ignored) |

## Earlier pilots (closed, not part of the result)

We fixed each pilot's stop rule before any model call. Each rule fired, and we stopped.

- **`pilots/sl5/`.** Do attack-path descriptions help a model write tests that catch wrong formal specifications of SL5 network clauses? They did not. Without the descriptions (arm T0) and with them (arm T1), the miss rate went from 44.1% to 45.0% in one open model family and from 34.2% to 37.8% in the other.
- **`pilots/cedar/`.** The same question for Cedar access policies. Neither model family reached the required 10-point drop in miss rate. On the wrong policies that we built by applying rule-based weakenings to the correct ones (the primary set), the miss rate went from 58.9% (T0) to 71.1% (T1) in one family and from 77.8% to 73.3% in the other.
- **`pilots/acse-eval/`.** Can the overlap between repeated LLM threat-model runs estimate what every run missed? It could not. Most answer-key items were found by every run or by none, leaving overlap-based estimators little to work with.

## Preexisting material

Some files were adapted from the author's repository for the Apart Research AI x Epistemics sprint (Nov 2026): `.gitignore`, the licence terms, `pyproject.toml` and `src/ftm/` (`llm.py`, the logged model-call wrapper, and `paths.py`). During this sprint, `llm.call` gained a `temperature` parameter. Everything else was written during the sprint.

## Data sources

- MITRE ATT&CK STIX data (`mitre-attack/attack-stix-data`; Enterprise, plus Mobile and ICS for one count), under MITRE's ATT&CK terms of use.
- The Technique Inference Engine (`center-for-threat-informed-defense/technique-inference-engine`, commit `42542d30f459ff1b23e15b654539789427e99611`), Apache-2.0.
- CISA cybersecurity advisories, as published on cisa.gov.
- ACSE-Eval (pilot only), CC BY-SA 4.0.

## License

Code is MIT; text, figures and results are CC BY 4.0; third-party material keeps its own terms. See `LICENSE`, and `THIRD_PARTY_NOTICES.md` for the third-party sources and their notices.
