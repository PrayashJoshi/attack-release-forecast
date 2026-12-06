# Research Questions & Limitations (working draft)
Written by: Prayash Joshi
Drafted with an LLM assistant (disclosed in the paper's LLM Usage Statement). Every number below is copied from a file named beside it; the wording of the question and the headline is the author's to set.

## Question

#### Can a threat group's next MITRE ATT&CK techniques be forecast from earlier ATT&CK releases, and which forecaster sets the bar when the test respects release order?

Each forecaster sees one ATT&CK Enterprise release and ranks the techniques a group does not yet have. It is scored on the group-technique links that first appear in the next release (Recall@20). Eleven releases, v10.1 to v20.0, give ten transitions; t = 0..3 are warm-up, t = 4..9 the primary window, and t = 6..9 the releases after the September 2024 snapshot of MITRE's Technique Inference Engine (TIE).

- RQ1: Does weighting each link by its age (recency) beat counting how many groups use a technique (popularity)?
- RQ2: Do tuned factorizations, or personalisation on top of recency, beat that bar? Does a random split change the answer?
- RQ3: Why does frozen TIE trail ATT&CK popularity on releases after its snapshot?
- Artifact: a benchmark (episodes, scorer, reference rankings, and a forecast from v20.1 made before v21) so any forecaster, including an LLM, can be scored the same way.

## Why it matters

- The sprint's Track 1 example project asks whether an agent anticipates a later advisory better than "techniques most common across all groups" (sprint page). That baseline is our popularity model. If a simple recency count beats it, the example's bar is too low.
- TIE (Turner et al., 2025) is MITRE CTID's recommender for "what technique comes next". Its training split samples report-technique pairs uniformly at random (`src/tie/matrix_builder.py`, commit `42542d30`; still `random.sample` at main `9dae153`, 2026-11-10), so its reported accuracy does not say how it does on techniques reported later.
- Time-decayed popularity is a known strong baseline in recommender systems (Ji et al., 2020), and random splits leak the future in offline evaluation (Ji et al., 2023; Sun, 2023). No time-ordered comparison of ATT&CK technique recommenders was found.
- MITRE publishes Enterprise releases about twice a year (release dates in `forecast/holdout.py`), so "the next release" is a natural, dated forecast target.

## Data, episodes and statistics

- Data: ATT&CK Enterprise STIX v10.1 to v20.0 (`mitre-attack/attack-stix-data`), TIE commit `42542d30` (6,236 reports), 11 CISA advisories. Checksums in `forecast/data_manifest.json`.
- Episode: one group in one transition. Targets are the group's new links whose technique existed at the earlier release and whose relationship was created on or after it. Known techniques are never ranked. Parent level maps sub-techniques to their parent (earliest creation date).
- Statistics: Recall@20 per episode, averaged; 95% bootstrap intervals that resample groups (B = 2000, seed 7); Wilcoxon signed-rank on per-group means; Holm over the three pre-specified hypotheses. Plan and amendments: `forecast/FREEZE.md`.

## RQ1. Does recency beat popularity?

- Popularity (TopTechniques) counts the groups that use each technique. Recency (RecExp2y) is the same count with each link weighted by exp(-age / 2 years).
- Result (parent, t = 4..9, 43 episodes, 30 groups): 0.395 against 0.342, +0.052 [+0.010, +0.107], Holm p = 0.037 (`forecast/results/summary.md`).
- Time constants of 1, 2 and 3 years and a two-year window all score 0.395 to 0.400 (`forecast/results/holdout.log`, descriptive).
- Added after the plan (`forecast/results/data_checks.md`, section 5): without batch links +0.058 [+0.011, +0.112]; the gain is positive in five of six transitions; leaving out 15.1 -> 16.1 gives +0.056 [-0.007, +0.140].

## RQ2. Do tuned factorizations or personalisation beat the bar?

- Weighted ALS on groups, software and campaigns, tuned only on earlier transitions: 0.304, -0.038 [-0.179, +0.077] against popularity, Holm p = 0.578. No evidence that it beats popularity.
- Recency blended with item similarity, tuned on earlier transitions (TunedBlend): 0.408, +0.014 [+0.005, +0.025] over recency. Giving similarity more weight for groups with more known techniques: +0.001. The blend's gain depends on how the two scores are scaled: rank -0.005, min-max +0.010, z-score +0.019 (`summary.md`, arm C).
- Random split (arm A, v20.0, 30 groups): the factorization's gain over popularity is larger under a random split than in release order by +0.120 [-0.003, +0.264]. The pre-set rule needs the lower bound above 0, so "a random split flatters factorization" is not shown.

## RQ3. Why does frozen TIE trail ATT&CK popularity?

- Sub-technique level, t = 6..9, 23 episodes from 20 groups (2 dropped). TIE's report counts trail ATT&CK popularity by -0.088 [-0.193, -0.017]. The gap splits into corpus -0.093 [-0.196, -0.025] (Holm p = 0.044), vocabulary +0.009 [+0.002, +0.017] and staleness -0.004 [-0.015, +0.007]. TIE's factorization adds +0.092 [+0.019, +0.204] over its own report counts (`summary.md`, arm B).
- Illustration, no test (`forecast/results/cisa_table.md`): on 7 group advisories published after TIE's snapshot, at sub-technique level TIE's report counts score 0.121 and ATT&CK popularity 0.066, the reverse of RQ3. At parent level the four models score 0.241 to 0.305.

## Artifact: the benchmark

- `forecast/bench/`: 78 parent and 83 sub-technique group episodes, 11 CISA advisories, top-50 rankings for five reference models, and rankings from v20.1 for every group, made before v21 exists. `score.py` reproduces the numbers above; `tests/test_reproduce.py` checks them (8 checks, no raw data needed). The repository is private; the files are shared with the submission.

### Limitations

- **The test windows were seen [limit].** An exploratory run scored every transition from v10.1 to v20.0 before the analysis plan was written (`FREEZE.md`). The plan fixes the analysis, not unseen data. The only unseen test is v21, which is not out.
- **Small [limit].** 30 groups carry RQ1 and RQ2; 20 carry RQ3; the CISA set is 7 (or 11) advisories. Intervals are wide, and one transition (15.1 -> 16.1, 14 of 43 episodes) carries enough of RQ1 that leaving it out moves the interval across zero.
- **The target is MITRE's publication event [assumption].** A new link means MITRE published it in that release, not that the group adopted the technique then. 7% of new parent links come in batches (one technique added to 3 or more groups at once); the newest source a new link cites is a median 0.8 years before the release (`data_checks.md`, sections 2 and 6).
- **TIE as we scored it [assumption].** TIE_Top counts the reports that mention a technique. TIE_WMF is weighted ALS fitted once on TIE's 6,236 reports with a fixed configuration (`forecast/holdout.py`), never refit on ATT&CK. 10% of new post-cutoff sub-technique links fall outside TIE's vocabulary.
- **The gap split has a fixed order [assumption].** Vocabulary is the remainder after the shared-vocabulary comparison; a different order of steps could divide the gap differently. The order was fixed in the plan before the run.
- **Groups only, Enterprise only [scope].** Recency and popularity give the same Recall@20 for 85% of software entities on the warm-up transitions; Mobile and ICS give 2 and 0 group episodes (`data_checks.md`, sections 4 and 7).
- **No LLM forecaster [scope].** The study sets the bar and the ruler; it does not test an LLM. Models trained after a release may have seen its answer, so only v21 is a clean test for them.
- **Not operational prioritisation [scope].** The task ranks what MITRE will document next for a group, not which techniques a defender should detect first. The best model finds about 40% of new links in its top 20, so most are missed.
