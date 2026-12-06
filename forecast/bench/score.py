"""Score technique rankings on the time-ordered ATT&CK benchmark. Needs only numpy and scipy.

A prediction file has one JSON line per episode:
    {"episode_id": "G0007|14.1->15.1", "ranking": ["T1059", "T1105", ...]}
The ranking is best first. Known techniques are dropped, then the first 50 remaining entries
are scored. Duplicates, unknown IDs and missing episodes are errors.

Examples (run from the repository root):
    uv run python forecast/bench/score.py --episodes groups_parent --pred my_model.jsonl
    uv run python forecast/bench/score.py --episodes groups_parent \\
        --pred forecast/bench/baselines/RecExp2y_groups_parent.jsonl --against TopTech

Episode sets: groups_parent, groups_subtech (windows: warmup t = 0..3, primary t = 4..9,
post_cutoff t = 6..9, which is part of primary); cisa_parent, cisa_subtech (11 advisories,
an illustration: no intervals or tests are reported).

For groups, each comparison reports the mean difference in Recall@20 with a 95% bootstrap
interval that resamples groups (B = 2000, seed 7), and a two-sided Wilcoxon signed-rank test
on per-group mean differences. These are the statistics of the accompanying paper.
"""
import argparse, json, math, pathlib, sys
from collections import defaultdict
import numpy as np

BENCH = pathlib.Path(__file__).resolve().parent
TOPK = 50


class SubmissionError(ValueError):
    pass


def read_jsonl(path):
    return [json.loads(line) for line in pathlib.Path(path).read_text().splitlines() if line.strip()]


def load_episodes(name, window):
    path = BENCH / "episodes" / f"{name}.jsonl"
    eps = read_jsonl(path)
    if window != "all":
        eps = [e for e in eps if window in e["windows"]]
    if not eps:
        raise SubmissionError(f"no episodes in {name} for window {window}")
    return eps


def load_predictions(path, episodes):
    """Check a prediction file against the episodes and return {episode_id: cleaned top-50 list}."""
    by_id = {}
    for i, row in enumerate(read_jsonl(path), 1):
        eid, rk = row.get("episode_id"), row.get("ranking")
        if not isinstance(eid, str) or not isinstance(rk, list):
            raise SubmissionError(f"{path}:{i}: needs 'episode_id' (string) and 'ranking' (list)")
        if eid in by_id:
            raise SubmissionError(f"{path}:{i}: episode {eid} appears twice")
        by_id[eid] = rk
    out = {}
    for e in episodes:
        if e["episode_id"] not in by_id:
            raise SubmissionError(f"{path}: missing episode {e['episode_id']}")
        rk = by_id[e["episode_id"]]
        if len(set(rk)) != len(rk):
            raise SubmissionError(f"{path}: duplicate technique in the ranking for {e['episode_id']}")
        known, cand = set(e["known"]), set(e["candidates"])
        bad = [x for x in rk if x not in known and x not in cand]
        if bad:
            raise SubmissionError(f"{path}: {e['episode_id']}: {bad[:3]} not in the release's technique list")
        out[e["episode_id"]] = [x for x in rk if x not in known][:TOPK]
    return out


def episode_metrics(ranking, targets):
    tg = set(targets)
    hit = [x in tg for x in ranking]
    n = len(tg)
    idcg = sum(1.0 / math.log2(r + 2) for r in range(min(20, n)))
    return {"r10": sum(hit[:10]) / n, "r20": sum(hit[:20]) / n, "r50": sum(hit[:50]) / n,
            "ndcg20": sum(1.0 / math.log2(r + 2) for r, h in enumerate(hit[:20]) if h) / idcg}


def paired(a, b, entities, seed=7, B=2000):
    """Mean difference, entity-clustered bootstrap 95% CI and Wilcoxon on entity means.

    The random draws follow forecast/holdout.py:paired_stats (an episode-level draw comes
    first), so the interval reproduces the published one exactly."""
    from scipy.stats import wilcoxon
    d = np.asarray(a, float) - np.asarray(b, float)
    rng = np.random.default_rng(seed)
    rng.integers(0, len(d), size=(B, len(d)))  # episode-level draw, kept for identical random state
    idx = defaultdict(list)
    for i, g in enumerate(entities):
        idx[g].append(i)
    ug = sorted(idx)
    sums = np.array([d[idx[g]].sum() for g in ug])
    cnts = np.array([len(idx[g]) for g in ug])
    bi = rng.integers(0, len(ug), size=(B, len(ug)))
    ci = np.quantile(sums[bi].sum(axis=1) / cnts[bi].sum(axis=1), [0.025, 0.975])
    gm = sums / cnts
    p = float(wilcoxon(gm, zero_method="wilcox", alternative="two-sided").pvalue) if np.any(np.abs(gm) > 1e-12) else float("nan")
    return {"diff": float(d.mean()), "ci95": [float(ci[0]), float(ci[1])], "wilcoxon_p": p,
            "n_episodes": len(d), "n_entities": len(ug)}


def score(episodes, preds):
    rows = [episode_metrics(preds[e["episode_id"]], e["targets"]) for e in episodes]
    return {k: float(np.mean([r[k] for r in rows])) for k in rows[0]}, [r["r20"] for r in rows]


def evaluate(episode_set, window, submissions, against):
    """submissions: {name: path}. against: reference model names from baselines/."""
    eps = load_episodes(episode_set, window)
    is_cisa = episode_set.startswith("cisa")
    runs, skipped = {}, []
    for name, path in submissions.items():
        runs[name] = score(eps, load_predictions(path, eps))
    for m in against:
        path = BENCH / "baselines" / f"{m}_{episode_set}.jsonl"
        if not path.exists():
            skipped.append(f"{m}: no baseline file for {episode_set}")
            continue
        ids = {r["episode_id"] for r in read_jsonl(path)}
        if any(e["episode_id"] not in ids for e in eps):
            skipped.append(f"{m}: does not cover window {window} (TIE baselines cover post_cutoff only)")
            continue
        runs.setdefault(m, score(eps, load_predictions(path, eps)))
    ents = [e["entity"] for e in eps]
    comps = {}
    if not is_cisa:
        for name in submissions:
            for m in against:
                if m in runs and m != name:
                    comps[f"{name} - {m}"] = paired(runs[name][1], runs[m][1], ents)
    return {"episode_set": episode_set, "window": window, "n_episodes": len(eps), "n_entities": len(set(ents)),
            "metrics": {k: v[0] for k, v in runs.items()}, "comparisons": comps, "skipped": skipped,
            "note": "illustration: no intervals or tests" if is_cisa else
            "Recall@20 differences; 95% CI resamples entities (B = 2000, seed 7); Wilcoxon on entity means"}


def report(res):
    L = [f"{res['episode_set']}, window {res['window']}: {res['n_episodes']} episodes, {res['n_entities']} entities",
         f"{'model':28s} {'R@10':>6s} {'R@20':>6s} {'R@50':>6s} {'NDCG@20':>8s}"]
    for name, m in res["metrics"].items():
        L.append(f"{name:28s} {m['r10']:6.3f} {m['r20']:6.3f} {m['r50']:6.3f} {m['ndcg20']:8.3f}")
    for name, c in res["comparisons"].items():
        L.append(f"{name}: {c['diff']:+.3f} [{c['ci95'][0]:+.3f}, {c['ci95'][1]:+.3f}], Wilcoxon p = {c['wilcoxon_p']:.3f}")
    L += [f"skipped {s}" for s in res["skipped"]] + [res["note"]]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--episodes", required=True,
                    choices=["groups_parent", "groups_subtech", "cisa_parent", "cisa_subtech"])
    ap.add_argument("--pred", nargs="*", default=[], help="prediction files; NAME=PATH sets the display name")
    ap.add_argument("--window", default=None, help="warmup, primary, post_cutoff or all (default: primary; all for cisa)")
    ap.add_argument("--against", nargs="*", default=None,
                    help="reference models from baselines/: TopTech RecExp2y TunedBlend TIE_Top TIE_WMF "
                         "(default: RecExp2y TunedBlend TopTech for groups; TopTech RecExp2y TIE_Top TIE_WMF for cisa)")
    ap.add_argument("--json", help="also write the result as JSON to this path")
    a = ap.parse_args(argv)
    cisa = a.episodes.startswith("cisa")
    window = a.window or ("all" if cisa else "primary")
    against = a.against if a.against is not None else (
        ["TopTech", "RecExp2y", "TIE_Top", "TIE_WMF"] if cisa else ["RecExp2y", "TunedBlend", "TopTech"])
    subs = {}
    for p in a.pred:
        name, _, path = p.rpartition("=") if "=" in p else (pathlib.Path(p).stem, "", p)
        subs[name] = path
    try:
        res = evaluate(a.episodes, window, subs, against)
    except SubmissionError as e:
        sys.exit(f"error: {e}")
    print(report(res))
    if a.json:
        pathlib.Path(a.json).write_text(json.dumps(res, indent=1) + "\n")


if __name__ == "__main__":
    main()
