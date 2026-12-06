"""Score the pilot runs against the Checkov answer key and evaluate the pre-registered kill criteria.

A find is a (resource id, check id) pair from a schema-valid run. A find matches when the pair is in the answer key.
Chao2 is the bias-corrected incidence form: S_obs + ((m-1)/m) * Q1(Q1-1) / (2(Q2+1)), where m is the number of runs and
Q1 and Q2 count items found in exactly one and exactly two runs.
Primary estimator input: matched finds only, as if a reviewer validated every find. Secondary: all finds.
Secondary recall: without the Lambda housekeeping checks CKV_AWS_115 and CKV_AWS_116 (fixed before attempt 2).
Usage: uv run python pilots/acse-eval/scripts/pilot_score.py [pilots/acse-eval/results/calls.jsonl]
"""
from __future__ import annotations

import itertools
import re
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TESTBED = ROOT / "testbed"
HOUSEKEEPING = {"CKV_AWS_115", "CKV_AWS_116"}
# Exploratory (added before scoring attempt 2): resources the CDK library generates, absent from the source code.
CDK_HELPER = re.compile(r"CustomResourceProvider|LogRetention|BucketNotificationsHandler|AWS679f53fac|Custom::|"
                        r"AutoDeleteObjects|CustomVpcRestrictDefaultSG")


def chao2(runs: list[set]) -> tuple[int, float]:
    m = len(runs)
    counts = defaultdict(int)
    for r in runs:
        for x in r:
            counts[x] += 1
    s_obs = len(counts)
    q1 = sum(c == 1 for c in counts.values())
    q2 = sum(c == 2 for c in counts.values())
    return s_obs, s_obs + ((m - 1) / m) * q1 * (q1 - 1) / (2 * (q2 + 1))


def jaccard_mean(runs: list[set]) -> float | None:
    vals = [len(a & b) / len(a | b) for a, b in itertools.combinations(runs, 2) if a | b]
    return statistics.mean(vals) if vals else None


def main(path: Path) -> dict:
    recs = [json.loads(l) for l in path.read_text().splitlines() if l.strip()]
    by = defaultdict(lambda: defaultdict(list))
    n_valid = 0
    for r in recs:
        if r.get("valid"):
            n_valid += 1
            finds = {(f["resource"], f["check"]) for f in r["parsed"]["findings"]}
            by[r["scenario"]][r["arm"]].append(finds)
    out = dict(n_calls=len(recs), schema_valid_rate=n_valid / len(recs) if recs else None, scenarios={})
    recalls_all = []
    for s in sorted(by):
        tb = json.loads((TESTBED / f"{s}.json").read_text())
        key = {(k["resource"], k["check"]) for k in tb["answer_key"]}
        cdk_path = {r["id"]: r["cdk_path"] or "" for r in tb["resources"]}
        key_src = {k for k in key if not CDK_HELPER.search(k[0] + " " + cdk_path[k[0]])}
        row = dict(key_size=len(key))
        for arm, runs in by[s].items():
            matched = [f & key for f in runs]
            rec_ = [len(m) / len(key) for m in matched]
            key_nh = {k for k in key if k[1] not in HOUSEKEEPING}
            rec_nh = [len(f & key_nh) / len(key_nh) for f in runs] if key_nh else None
            recalls_all += rec_
            n_finds = sum(len(f) for f in runs)
            obs_m, est_m = chao2(matched)
            obs_a, est_a = chao2(runs)
            row[arm] = dict(
                n_runs=len(runs), recall_per_run=[round(x, 3) for x in rec_],
                median_recall=statistics.median(rec_), union_recall=len(set().union(*matched)) / len(key),
                key_size_no_housekeeping=len(key_nh),
                median_recall_no_housekeeping=statistics.median(rec_nh) if rec_nh else None,
                key_size_source_only=len(key_src),
                median_recall_source_only=statistics.median([len(f & key_src) / len(key_src) for f in runs]) if key_src else None,
                match_share=(sum(len(m) for m in matched) / n_finds) if n_finds else None,
                chao2_matched=dict(s_obs=obs_m, estimate=round(est_m, 2), rel_error=round(est_m / len(key) - 1, 3)),
                chao2_all=dict(s_obs=obs_a, estimate=round(est_a, 2), rel_error=round(est_a / len(key) - 1, 3)),
                jaccard_all=jaccard_mean(runs), jaccard_matched=jaccard_mean(matched))
        out["scenarios"][s] = row
    sc = out["scenarios"]
    lens_ok = [s for s in sc if "lens" in sc[s]]
    med_recall = statistics.median(recalls_all) if recalls_all else None
    j_diff = [sc[s]["lens"]["jaccard_all"] - sc[s]["repeat"]["jaccard_all"] for s in sc
              if "lens" in sc[s] and "repeat" in sc[s] and None not in (sc[s]["lens"]["jaccard_all"], sc[s]["repeat"]["jaccard_all"])]
    out["kill"] = dict(
        a_key_built=f"{len(sc)}/5 scenarios with scored runs",
        b_median_recall=med_recall,
        b_fires=med_recall is not None and (med_recall > 0.9 or med_recall < 0.1),
        c_chao2_within_10pct=sum(abs(sc[s]["lens"]["chao2_matched"]["rel_error"]) <= 0.10 for s in lens_ok),
        c_fires=sum(abs(sc[s]["lens"]["chao2_matched"]["rel_error"]) <= 0.10 for s in lens_ok) >= 4,
        d_median_jaccard_lens_minus_repeat=statistics.median(j_diff) if j_diff else None,
        d_fires=bool(j_diff) and statistics.median(j_diff) >= 0,
        f_schema_valid_below_0_8=out["schema_valid_rate"] is not None and out["schema_valid_rate"] < 0.8,
    )
    return out


if __name__ == "__main__":
    p = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "results" / "calls-v2.jsonl"
    res = main(p)
    (p.parent / (p.stem + "-score.json")).write_text(json.dumps(res, indent=1))
    print(json.dumps(res["kill"], indent=1))
    for s, row in res["scenarios"].items():
        for arm in ("lens", "repeat", "smoke"):
            if arm in row:
                a = row[arm]
                print(f"{s:30s} {arm:6s} key={row['key_size']:3d} med_recall={a['median_recall']:.2f} "
                      f"union={a['union_recall']:.2f} chao2(matched)={a['chao2_matched']['estimate']} "
                      f"match_share={a['match_share']} jacc={a['jaccard_all']}")
