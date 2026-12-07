# Pre-specified analysis: time-ordered ATT&CK release holdout

Written 2026-12-06, before arms A-C below are run. Pre-run review passed 2026-12-06.

**What was already seen.** An exploratory pilot scored every transition from ATT&CK v10.1 to v20.0 (parent and sub-technique levels) and a census of post-cutoff CISA advisories. Its numbers informed this file. So the windows below are not unseen data: this file fixes the analysis after exploratory scoring, and the paper says so. Arms A-C are new computations; none of their outputs had been seen when this file was written. Any change after this file is committed is recorded as a dated amendment at the end, never by editing the text above it.

## Data

| File | Source | SHA-256 |
|---|---|---|
| `enterprise-attack-{10.1,11.3,12.1,13.1,14.1,15.1,16.1,17.1,18.1,19.2,20.0}.json` | `https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack-<v>.json` | listed in `forecast/data_manifest.json` |
| `combined_dataset_full_frequency.json`, `combined_dataset_parent_only.json` | TIE repository `center-for-threat-informed-defense/technique-inference-engine`, commit `42542d30f459ff1b23e15b654539789427e99611` (2024-09-07), path `data/` | listed in `forecast/data_manifest.json` |
| `app.trained.model.zip` | same commit, path `src/tie-web-interface/public/` | listed in `forecast/data_manifest.json` |

Release dates come from the `attack-stix-data` `index.json`. Files are stored in `data/raw/` (git-ignored).

## Episodes (unchanged from the pilot)
- Transitions: v10.1 -> 11.3 -> 12.1 -> 13.1 -> 14.1 -> 15.1 -> 16.1 -> 17.1 -> 18.1 -> 19.2 -> 20.0 (t = 0..9). Warm-up t = 0..3; primary window t = 4..9; post-cutoff window t = 6..9 (a subset of the primary window, reported as a subset, not a replication).
- An episode is a (group, transition) pair. It needs the group present at the earlier release and at least one new group-technique link whose technique existed at the earlier release and whose relationship `created` date is on or after the earlier release date (links back-dated before the release are excluded). Parent level maps sub-techniques to their parent.
- Known techniques (the group's links at the earlier release) are never ranked.

## Models (unchanged from the pilot unless stated)
TopTechniques (count of groups using a technique), RecExp2y (each link weighted by exp(-age/2 years)), CosJ_rec (item cosine over groups, software and campaigns), WALS_G and WALS_J (weighted ALS on groups only, and on groups + software + campaigns; 64-config grid k x alpha x reg), BPR_G and BPR_J (9-config grid), frozen TIE (TIE_Top = report counts; TIE_WMF = WALS fitted on the 6,236 pre-cutoff reports, scored only from t = 6). Every hyperparameter is chosen at transition t by mean Recall@20 over transitions 0..t-1 only.

## Metric and statistics
- Primary metric: Recall@20 per episode, averaged over episodes (macro). Secondary: Recall@10, Recall@50, NDCG@20.
- Primary interval: group-clustered bootstrap, B = 2000, seed 7. Episode-level and release-clustered intervals are secondary.
- Tests: two-sided Wilcoxon signed-rank on per-group mean differences (groups, not episodes, are the unit). Holm correction over H1-H3.

## Primary hypotheses (Holm family)
- **H1** (parent, t = 4..9): RecExp2y - TopTechniques > 0.
- **H2** (parent, t = 4..9): WALS_J - TopTechniques. The statement "no prior-tuned factorization beats popularity" is reported only if this difference is not significantly above 0 after Holm; the 95% upper bound is always reported, and the wording is "no evidence that it beats", not "equal".
- **H3** (sub-technique, t = 6..9): the corpus share of frozen TIE's gap (arm B) is below 0.

## Arm A: random split vs time order (same corpus, same groups)
- Snapshot v20.0 (primary) and v14.1 (secondary). Level: parent (primary), sub-technique (secondary).
- Groups: the groups with at least one parent episode in t = 4..9 (primary); all groups with at least 2 links (secondary).
- Split: for each group with at least 2 links, hold out round(20%) of its links (at least 1), uniformly at random; seeds 0-4. Every group's held-out links are removed from training. Software and campaign rows stay whole.
- Tuning: a further 20% of each group's training links is held out as validation (same seed); WALS_G and WALS_J configs (64-grid), BPR_G config (9-grid) and the Rec+CosJ blend weight lambda (0..1 in 0.1 steps) are chosen on validation mean Recall@20, then refitted on all training links.
- Models: TopTechniques, RecExp2y, CosJ_rec, WALS_G, WALS_J, BPR_G, blend.
- Estimand: per group, L_rand = mean over seeds of (WALS_J - TopTechniques) under the random split, and L_time = mean over that group's t = 4..9 episodes of (WALS_J - TopTechniques). Report the mean over groups of L_rand - L_time with a group bootstrap 95% CI. "A random split flatters factorization" is stated only if the lower bound is above 0. L_rand alone is reported with its CI.

## Arm B: decomposing frozen TIE's gap (t = 6..9)
- Level: sub-technique (primary), parent (secondary).
- Shared vocabulary S_t: techniques present both in STIX at the earlier release and in TIE's vocabulary.
- STIX_TopFrozen: TopTechniques counted on v15.1 (the last ATT&CK release before the TIE commit).
- Episode set: episodes with at least one new link inside S_t (the number dropped is reported). All terms are computed on this set.
- Terms (each with group-clustered CI): total = TIE_Top - STIX_Top (all candidates); vocabulary = total - (TIE_Top_S - STIX_Top_S); staleness = STIX_TopFrozen_S - STIX_Top_S; corpus = TIE_Top_S - STIX_TopFrozen_S. Here _S means candidates and new links restricted to S_t. total = vocabulary + staleness + corpus.
- Also reported: TIE_WMF_S - TIE_Top_S (factorization over its own popularity, shared vocabulary).

## Arm C: personalisation gain with score scaling tuned on earlier releases
- Blend: (1 - lambda) * s(RecExp2y) + lambda * s(CosJ_rec) with s in {rank percentile, min-max, z-score}; (s, lambda) chosen jointly at each t on transitions 0..t-1 (ties: first in that order, then smaller lambda). Group-size shrinkage variant: weight n_g / (n_g + m), (s, m) chosen the same way.
- Estimand: tuned blend - RecExp2y, parent t = 4..9 (primary), sub-technique (secondary).
- Margin delta = 0.02 Recall@20, set after the exploratory runs. "Personalisation adds less than delta" iff the group-clustered upper bound is below delta; "adds a gain" iff the lower bound is above 0; otherwise inconclusive.
- Secondary: each scaling's tuned-lambda blend vs RecExp2y, Holm within those three.

## Illustrative table (no test)
Post-cutoff CISA advisories with a hand-verified primary group and original release date (7 group advisories; 11 including software advisories), scored from the last ATT&CK release before each advisory: RecExp2y, TopTechniques, TIE_Top, TIE_WMF, parent and sub-technique Recall@20. Reported as illustration of report-domain targets, not as a test.

## Amendments

**2026-12-06, illustrative table.** Written after its first run. The rules below were set before that run, and the run used them.
1. Dates. Each advisory is dated by the page text that is scored. The version history on three pages shows a later substantive update: AA24-109A (2025-11-13), AA25-071A (2026-08-18) and AA24-131A (2024-11-08; original 2024-05-10). These three are scored from the release before the update and marked as revisions. The 7 group advisories at original release are unchanged. Two later edits fall before the next ATT&CK release and do not change the scoring release (AA24-207A, AA25-239A). One correction concerns indicators only (AA25-141A).
2. Three more releases. Three advisories need a release that was not among the 11 above: AA26-194A needs 19.1, AA24-109A needs 18.0 and AA24-131A needs 16.0. The first run scored them from the latest earlier release on disk (18.1, 17.1 and 15.1), marked as fallbacks. The three releases were then downloaded from the same source (`attack-stix-data`) and added to `forecast/data_manifest.json`, and the table was re-run. The reported table scores all 11 advisories at the required release. Compared with the first run, the only change to a 7-advisory mean is TIE_WMF at parent level (0.319 to 0.295).
3. Parent-level link age uses the earliest `created` date among a parent's sub-technique links, as in the holdout. The exploratory census used the latest date, which changes one exploratory value (AA24-190A, RecExp2y at parent level).

**2026-12-06, benchmark files and forward forecast.** Written before ATT&CK v21 is published. No reported result changes.
1. Software. This plan never included Software entities. A Software replication of H1 was considered and not run, because on the warm-up transitions RecExp2y and TopTechniques give equal Recall@20 for 85% (parent) and 98% (sub-technique) of software entities. Without targets, the two models' top-20 lists share 17 or 18 of 20 techniques at every release from t = 4 onwards (`forecast/results/data_checks.md`, section 4). No Software outcome outside the warm-up transitions was computed.
2. `forecast/bench/` packages the group episodes, the CISA ledger and the reference rankings. `export_bench.py` requires every episode's Recall@20 and target ranks to equal the frozen results.
3. Forward forecast. `forecast/bench/forecast_v21/` holds rankings from ATT&CK 20.1 for every group, for TopTechniques, RecExp2y, TunedBlend, TIE_Top and TIE_WMF. TunedBlend's scaling and lambda are chosen on t = 0..9 by the arm C rule (parent: z-score, 0.4; sub-technique: min-max, 0.6). Once v21 is published, these rankings will be scored with the episode rules above (release_from = 20.1) and the metric and statistics above. The primary comparison is RecExp2y - TopTechniques at parent level, and it will be reported whatever its outcome.

**2026-12-06, two descriptive checks added after the freeze** (`forecast/results/data_checks.md`, sections 5 and 6; no test, no correction). Written after they were computed.
1. H1 sensitivity: H1 per transition, with each transition left out, and with batch links removed from the targets. Leaving out 15.1 -> 16.1 gives an interval that crosses zero; the other five leave-one-out intervals and the batch-free interval stay above zero.
2. Evidence age: the time from the newest dated source a new link cites to the release that adds it.

**2026-12-06, other ATT&CK domains (counts only).** A replication of H1 on ATT&CK Mobile and ICS was considered. Their releases 10.1 to 20.0 were downloaded from the same source and added to `forecast/data_manifest.json`. Under the episode rules above they give 2 (Mobile) and 0 (ICS) group episodes in t = 4..9 (`forecast/results/data_checks.md`, section 7), so no model was scored on them and no test was run.

**2026-12-07, more descriptive checks added after the freeze** (`forecast/posthoc_checks.py`, results in `forecast/results/posthoc_checks.md`; no test added, no correction). Written after they were computed. They show how few episodes carry the gains.
1. H1: the three best of 43 episodes supply 89% of the summed gain; without them the difference is +0.006 [-0.015, +0.029]. On episodes with 5+ new links it is +0.011 [-0.026, +0.048]. At Recall@50 the sign reverses (-0.045 [-0.121, +0.011]).
2. H3: one one-link episode supplies 47% of the corpus term; without the three largest episodes the interval crosses zero.
3. Also reported there: other cutoffs and metrics, TunedBlend - RecExp2y, the random-split difference between RecExp2y and TopTechniques, H1 with random tie-breaking, the shared recency order, and one advisory's share of the CISA sub-technique difference.

**2026-12-07, all planned metrics under the same checks, added after the freeze** (`forecast/metric_stress.py`, results in `forecast/results/metric_stress.md`; no test added, no correction). Written after it was computed (first run 07:54 UTC) and after its figure and table were made. Recall@20 stays the primary metric.
1. RecExp2y - TopTechniques on Recall@10, Recall@20, Recall@50 and NDCG@20, under the checks that were earlier run mainly on Recall@20. The 3 best and 3 worst episodes are chosen per metric. The Recall@10 and NDCG@20 intervals stay above zero in every check. The Recall@20 interval crosses zero in three checks (without 15.1 -> 16.1, episodes with 5+ new links, without the 3 best episodes). At Recall@50, the interval lies below zero without the 3 best episodes (-0.069 [-0.140, -0.016]) and without the 3 best and 3 worst (-0.014 [-0.024, -0.005]).
2. Also reported there: NDCG@20 on episodes where both models find the same number of new links in the top 20, and the Recall@k difference for k = 1 to 50 with pointwise intervals.
