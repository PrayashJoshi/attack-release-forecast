# Time-ordered ATT&CK technique forecasting: benchmark card

The task: given a threat group's techniques in one MITRE ATT&CK® Enterprise release, rank the techniques it does not yet have, so that the ones MITRE adds to the group in the next release come first. Every episode is scored only on links published after the release the ranker sees. Scoring a model needs only the files in this folder, `score.py`, numpy and scipy.

## What is in the folder

| Path | Contents |
|---|---|
| `episodes/groups_{parent,subtech}.jsonl` | One line per (group, release transition), v10.1 to v20.0. 78 parent and 83 sub-technique episodes. |
| `episodes/cisa_{parent,subtech}.jsonl` | 11 CISA advisories (7 group advisories at original release, 4 others). Illustration only. |
| `baselines/` | Top-50 rankings of the reference models for every episode. |
| `forecast_v21/` | Rankings for every group in ATT&CK v20.1, written before v21 was published. |
| `score.py` | The scorer. |
| `export_bench.py` | Rebuilds every file from the raw data and checks it against the paper's results. |
| `tests/test_reproduce.py` | Checks the files, the episode rules and the paper's numbers. Needs no raw data. |
| `MANIFEST.json` | SHA-256 of every file and of the raw inputs. |
| `NOTICE` | MITRE's copyright and licence, which apply to these derived files. |

## Episode rules

An episode is one group in one transition from release `release_from` to `release_to`.

- The group has at least one technique in `release_from`.
- `candidates` are the techniques in `release_from` that the group does not have. `known` are the ones it has. Known techniques are never scored.
- `targets` are the group's new links in `release_to` whose technique already existed in `release_from` and whose relationship was created on or after the `release_from` date. `target_created` lists those dates.
- At parent level, sub-techniques map to their parent, and a parent link takes the earliest creation date among its sub-technique links.

The creation-date rule matters. At sub-technique level, t = 4..9, the rule leaves 45 episodes, and recency (0.185) beats binary weighted ALS on groups, software and campaigns (0.173). Without the rule, 66 episodes remain and the order reverses (0.125 against 0.132). This comparison has no interval; it comes from `forecast/results/holdout.log`.

## Windows

The transitions are numbered t = 0..9. `warmup` is t = 0..3, `primary` is t = 4..9, and `post_cutoff` is t = 6..9: the releases after the September 2024 snapshot of the Technique Inference Engine (TIE). `post_cutoff` is part of `primary`, not a separate test. Tune only on transitions before the one you score; the paper's tuned models choose their settings at transition t from transitions 0..t-1.

**All transitions from v10.1 to v20.0 were scored during exploratory work before the analysis plan was fixed.** They are not unseen data. ATT&CK v20.1 adds no group-technique links, so the first unseen test is the transition from v20.1 to v21, scored against the rankings in `forecast_v21/`.

## Scoring

Write one line per episode, with the best technique first:

```json
{"episode_id": "G0007|14.1->15.1", "ranking": ["T1059", "T1105", "T1027"]}
```

Then run, from the repository root:

```bash
uv run python forecast/bench/score.py --episodes groups_parent --pred my_model.jsonl --against RecExp2y TunedBlend TopTech
```

The scorer drops known techniques, then scores the first 50 remaining entries. It rejects a file with a missing episode, a repeated technique or an ID outside the release. It reports Recall@10, @20 and @50 and NDCG@20, averaged over episodes. For each comparison it reports the Recall@20 difference, a 95% bootstrap interval that resamples groups (B = 2000, seed 7), and a two-sided Wilcoxon signed-rank test on per-group mean differences. Groups are the unit because 43 primary parent episodes come from 30 groups. `--json PATH` saves the result. For CISA it reports means only.

## Reference results (Recall@20)

| Model | Parent, primary (43 episodes) | Parent, post-cutoff (21) | Sub-technique, primary (45) | Sub-technique, post-cutoff (25) |
|---|---|---|---|---|
| TopTech: groups using the technique | 0.342 | 0.378 | 0.173 | 0.201 |
| RecExp2y: the same count, each link weighted by exp(-age / 2 years) | 0.395 | 0.410 | 0.185 | 0.209 |
| TunedBlend: RecExp2y blended with item similarity, tuned on earlier transitions | 0.408 | 0.428 | 0.198 | 0.226 |
| TIE_Top: TIE's report counts | | 0.271 | | 0.120 |
| TIE_WMF: TIE's factorization, fitted on its 6,236 reports | | 0.332 | | 0.201 |

RecExp2y beats TopTech at parent level, primary window: +0.052 [+0.010, +0.107], Wilcoxon p = 0.012. TunedBlend beats RecExp2y: +0.014 [+0.005, +0.025]. A new model should be compared with RecExp2y and TunedBlend, not with TopTech alone.

## Using the benchmark with your own model

- A ranker for an episode may use only data published before `release_from_date`: ATT&CK releases up to `release_from` (download them with `forecast/fetch_data.py`) and reports dated before `release_from_date`.
- A language model trained after an episode's `release_to` date may have seen its answer. For such models only the v21 forecast is a clean test.
- To score `forecast_v21/` once v21 is out: add the v21 file to `forecast/data_manifest.json` and to the release lists, build the v20.1 -> v21 episodes with the same rules, and score the rankings in that folder.

## Limits

- **Small.** 30 groups carry the primary parent result. Intervals are wide, and the CISA set (7 and 11 advisories) is too small for a test.
- **The target is MITRE's publication event.** A new link means MITRE published it in that release, not that the group started using the technique then. In 7% of new parent links (27 of 382), one release adds the same technique to 3 or more groups (`forecast/results/data_checks.md`).
- **Vocabulary.** 10% of new post-cutoff sub-technique links (35 of 352) point to techniques outside TIE's vocabulary; this gap caps TIE's possible score.
- **Groups only.** Software episodes are not included. On the warm-up transitions, RecExp2y and TopTech give the same Recall@20 for 85% of software entities at parent level, so a software set would not separate the reference models.
- **Enterprise only.** ATT&CK Mobile and ICS give 2 and 0 group episodes in t = 4..9 under the same rules (`forecast/results/data_checks.md`, section 7): those domains add new groups and software rather than techniques to existing groups.
- **Not for operations.** The benchmark ranks what MITRE will document next. It does not rank which techniques a defender should detect first.

## Rebuild and check

```bash
uv run python forecast/fetch_data.py                 # raw data, checked against forecast/data_manifest.json
uv run python forecast/bench/export_bench.py         # rebuild; stops if any episode differs from the frozen results
uv run python forecast/bench/tests/test_reproduce.py # 8 checks, under a second
```

`export_bench.py` recomputes every reference model and requires each episode's Recall@20 and target ranks to equal the values in `forecast/results/holdout_results.json`, `arms_bc.json` and `cisa_table.json`.
