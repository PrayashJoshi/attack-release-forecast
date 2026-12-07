"""Recency minus popularity on every planned metric under the same stress checks (descriptive).

The checks in posthoc_checks.py and data_checks.py were run on Recall@20 only. This script
repeats them on all four planned metrics (Recall@10, Recall@20, Recall@50, NDCG@20), and gives
the Recall@k difference at every list length k = 1..50. Recall@20 stays the primary metric.
NDCG@20 rises with extra hits as well as with better order, so it is also scored on the episodes
where both models find the same number of new links in their top 20: there only the order differs.
No test is added and no correction applies. Added after the freeze.

"3 best" and "3 worst" are chosen per metric, by that metric's own episode differences, so each
metric loses the episodes that help it most. Intervals are the scorer's (B = 2000, seed 7,
groups resampled). Intervals over k are pointwise.

Reads forecast/bench/ and, to check the Recall@20 column, forecast/results/. Writes
forecast/results/metric_stress.{json,md}. Zero LLM calls.
"""
import json, sys, pathlib
from collections import Counter, defaultdict
import numpy as np

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "bench"))
import holdout as H  # noqa: E402
import score as S    # noqa: E402

METRICS = ["ndcg20", "r10", "r20", "r50"]
NAMES = {"ndcg20": "NDCG@20", "r10": "Recall@10", "r20": "Recall@20 (primary)", "r50": "Recall@50"}
A, B = "RecExp2y", "TopTech"


def load(level):
    eps = S.load_episodes(f"groups_{level}", "primary")
    return eps, {m: S.load_predictions(S.BENCH / "baselines" / f"{m}_groups_{level}.jsonl", eps) for m in (A, B)}


def values(eps, pred, metric, targets=lambda e: e["targets"]):
    return [np.array([S.episode_metrics(pred[m][e["episode_id"]], targets(e))[metric] for e in eps]) for m in (A, B)]


def stat(a, b, eps, keep=None):
    keep = list(range(len(eps))) if keep is None else [int(i) for i in keep]
    r = S.paired(a[keep], b[keep], [eps[i]["entity"] for i in keep])
    d = (a - b)[keep]
    r["wins_ties_losses"] = [int((d > 1e-12).sum()), int((np.abs(d) <= 1e-12).sum()), int((d < -1e-12).sum())]
    return r


def main():
    H.log_run("start", step="metric_stress")
    eps, pred = load("parent")
    sub_eps, sub_pred = load("subtech")
    size = np.array([len(e["targets"]) for e in eps])
    rel = [f"{e['release_from']}->{e['release_to']}" for e in eps]
    added = defaultdict(Counter)
    for e in eps:
        added[e["t"]].update(e["targets"])
    solo = lambda e: [x for x in e["targets"] if added[e["t"]][x] < 3]
    solo_eps = [e for e in eps if solo(e)]

    checks = {}
    for q in METRICS:
        a, b = values(eps, pred, q)
        d = a - b
        order = np.argsort(-d, kind="mergesort")
        c = {"all": stat(a, b, eps),
             "subtech": stat(*values(sub_eps, sub_pred, q), sub_eps),
             "without_batch_links": stat(*values(solo_eps, pred, q, solo), solo_eps),
             "five_plus_links": stat(a, b, eps, np.where(size >= 5)[0]),
             "without_3_best": stat(a, b, eps, order[3:]),
             "without_3_best_3_worst": stat(a, b, eps, order[3:-3])}
        for r in sorted(set(rel)):
            c[f"without_{r}"] = stat(a, b, eps, [i for i in range(len(eps)) if rel[i] != r])
        c["top3_share"] = float(d[order[:3]].sum() / d.sum()) if d.sum() > 0 else None
        checks[q] = c

    cum = {m: np.array([np.cumsum([x in set(e["targets"]) for x in pred[m][e["episode_id"]]]) / len(e["targets"])
                        for e in eps]) for m in (A, B)}
    depth = []
    for k in range(1, S.TOPK + 1):
        a, b = cum[A][:, k - 1], cum[B][:, k - 1]
        r = S.paired(a, b, [e["entity"] for e in eps])
        depth.append({"k": k, "recency": float(a.mean()), "popularity": float(b.mean()), "diff": r["diff"], "ci95": r["ci95"]})

    same_hits = {}
    for lev, (ee, pp) in {"parent": (eps, pred), "subtech": (sub_eps, sub_pred)}.items():
        a2, b2 = values(ee, pp, "r20")
        an, bn = values(ee, pp, "ndcg20")
        tied = np.where(np.abs(a2 - b2) <= 1e-12)[0]
        same_hits[lev] = stat(an, bn, ee, tied) | {"share_of_summed_ndcg_gain": float((an - bn)[tied].sum() / (an - bn).sum())}

    # The Recall@20 column and the planned cutoffs must equal the results already reported.
    ph = json.loads((H.OUT_DIR / "posthoc_checks.json").read_text())["h1"]
    dc = json.loads((H.OUT_DIR / "data_checks.json").read_text())["h1_sensitivity"]
    same = lambda x, y: np.allclose([x["diff"], *x["ci95"]], [y["diff"], *y["ci95"]], atol=1e-12)
    r20 = checks["r20"]
    assert all(same(checks[q]["all"], ph["diff_by_metric"][q]) for q in METRICS)
    assert same(r20["without_3_best"], ph["without_top3"]) and same(r20["five_plus_links"], ph["five_plus_links_r20"])
    assert same(r20["without_3_best_3_worst"], ph["without_3_best_3_worst"])
    assert same(r20["without_batch_links"], dc["without_batch_links"])
    assert all(same(r20[f"without_{r}"], v["without_this_transition"]) for r, v in dc["per_transition"].items())
    assert all(same(depth[k - 1], checks[q]["all"]) for k, q in ((10, "r10"), (20, "r20"), (50, "r50")))

    res = {"comparison": f"{A} - {B}", "checks": checks, "ndcg20_same_hits_in_top20": same_hits, "depth_parent": depth}
    (H.OUT_DIR / "metric_stress.json").write_text(json.dumps(res, indent=1) + "\n")
    f = lambda r: f"{r['diff']:+.3f} [{r['ci95'][0]:+.3f}, {r['ci95'][1]:+.3f}]"
    rows = [k for k in checks["r20"] if k != "top3_share"]
    L = ["# Recency minus popularity: every planned metric under the same checks", "",
         "Descriptive, added after the freeze; no test is added and no correction applies. Recall@20 is the primary metric. "
         "Brackets are 95% intervals that resample groups (B = 2000, seed 7). The 3 best and 3 worst episodes are chosen per metric.", "",
         "| Check | n | " + " | ".join(NAMES[q] for q in METRICS) + " |", "|---|---|" + "---|" * len(METRICS)]
    L += [f"| {k} | {checks['r20'][k]['n_episodes']} | " + " | ".join(f(checks[q][k]) for q in METRICS) + " |" for k in rows]
    L += ["| wins / ties / losses (all) | 43 | " + " | ".join("{} / {} / {}".format(*checks[q]["all"]["wins_ties_losses"]) for q in METRICS) + " |",
          "| share of summed gain from 3 best | 43 | " + " | ".join("-" if checks[q]["top3_share"] is None else f"{checks[q]['top3_share']:.0%}" for q in METRICS) + " |",
          "", "## NDCG@20 where both models find the same number of new links in the top 20 (order only)", ""]
    L += [f"- {lev}: {f(v)} on {v['n_episodes']} episodes; wins / ties / losses {v['wins_ties_losses'][0]} / {v['wins_ties_losses'][1]} / {v['wins_ties_losses'][2]}; "
          f"{v['share_of_summed_ndcg_gain']:.0%} of the summed NDCG@20 gain." for lev, v in same_hits.items()]
    L += ["", "## Recall@k difference by list length (pointwise intervals)", "", "| k | Recency | Popularity | Difference |", "|---|---|---|---|"]
    L += [f"| {r['k']} | {r['recency']:.3f} | {r['popularity']:.3f} | {f(r)} |" for r in depth]
    (H.OUT_DIR / "metric_stress.md").write_text("\n".join(L) + "\n")
    H.log_run("end", step="metric_stress", outputs=["forecast/results/metric_stress.json", "forecast/results/metric_stress.md"])
    print("\n".join(L))


if __name__ == "__main__":
    main()
