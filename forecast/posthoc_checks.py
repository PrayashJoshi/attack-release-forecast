"""Descriptive checks computed after the freeze: no test is added and no correction applies.

1. H1 (RecExp2y - TopTechniques, parent, t = 4..9): wins, ties and losses, how much
   a few episodes carry, other cutoffs and metrics, and where the extra hits come from.
2. TunedBlend - RecExp2y on the same episodes.
3. Random split at v20.0, parent: RecExp2y - TopTechniques.
4. H1 with ties broken at random (200 draws per episode, averaged).
5. Concentration of the corpus term of H3 and of TIE_WMF - TIE_Top (sub-technique).
6. The shared recency order, the CISA sub-technique comparison and the forward forecast.

Reads forecast/bench/ and forecast/results/; item 4 also reads the raw ATT&CK files.
Writes forecast/results/posthoc_checks.{json,md}. Zero LLM calls.
"""
import json, sys, hashlib, itertools, pathlib
from collections import Counter, defaultdict
import numpy as np

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE / "bench"))
import holdout as H  # noqa: E402
import score as S    # noqa: E402

MODELS = ["TopTech", "RecExp2y", "TunedBlend"]
METRICS = ["r10", "r20", "r50", "ndcg20"]
RESOURCE_DEV = ["T1584", "T1585", "T1587", "T1608"]


def load(level):
    eps = S.load_episodes(f"groups_{level}", "primary")
    pred = {m: S.load_predictions(S.BENCH / "baselines" / f"{m}_groups_{level}.jsonl", eps) for m in MODELS}
    met = {m: [S.episode_metrics(pred[m][e["episode_id"]], e["targets"]) for e in eps] for m in MODELS}
    return eps, pred, {m: {k: np.array([r[k] for r in met[m]]) for k in METRICS} for m in MODELS}


def cmp(a, b, ents, keep=None):
    keep = range(len(a)) if keep is None else keep
    return S.paired([a[i] for i in keep], [b[i] for i in keep], [ents[i] for i in keep])


def wtl(d):
    return {"better": int((d > 1e-12).sum()), "tied": int((np.abs(d) <= 1e-12).sum()), "worse": int((d < -1e-12).sum())}


def h1_and_blend():
    eps, pred, met = load("parent")
    ents = [e["entity"] for e in eps]
    n_links = np.array([len(e["targets"]) for e in eps])
    big = [i for i in range(len(eps)) if n_links[i] >= 5]
    rec, top, blend = met["RecExp2y"], met["TopTech"], met["TunedBlend"]
    d = rec["r20"] - top["r20"]
    order = [int(i) for i in np.argsort(-d, kind="mergesort")]

    hits = {m: 0 for m in MODELS}
    gained, lost = Counter(), Counter()
    for e in eps:
        t20 = {m: set(pred[m][e["episode_id"]][:20]) & set(e["targets"]) for m in MODELS}
        for m in MODELS:
            hits[m] += len(t20[m])
        gained.update(t20["RecExp2y"] - t20["TopTech"])
        lost.update(t20["TopTech"] - t20["RecExp2y"])
    total = int(n_links.sum())

    h1 = {
        "n_episodes": len(eps), "n_groups": len(set(ents)), "n_links": total,
        "links_per_episode": {"median": float(np.median(n_links)), "min": int(n_links.min()), "max": int(n_links.max())},
        "means": {m: {k: float(met[m][k].mean()) for k in METRICS} for m in MODELS},
        "diff_by_metric": {k: cmp(rec[k], top[k], ents) for k in METRICS},
        "wins": wtl(d),
        "top3_episodes": [{"episode": eps[i]["episode_id"], "new_links": int(n_links[i]), "diff": float(d[i])} for i in order[:3]],
        "top3_share": float(d[order[:3]].sum() / d.sum()),
        "without_top3": cmp(rec["r20"], top["r20"], ents, order[3:]),
        "without_3_best_3_worst": cmp(rec["r20"], top["r20"], ents, order[3:-3]),
        "five_plus_links_r20": cmp(rec["r20"], top["r20"], ents, big),
        "five_plus_links_r10": cmp(rec["r10"], top["r10"], ents, big),
        "hits_top20": hits,
        "link_weighted": {m: hits[m] / total for m in MODELS},
        "hits_gained": int(sum(gained.values())), "hits_lost": int(sum(lost.values())),
        "gained_resource_development": int(sum(gained[t] for t in RESOURCE_DEV)),
    }
    bd = blend["r20"] - rec["r20"]
    bl = {"wins": wtl(bd), "five_plus_links_r20": cmp(blend["r20"], rec["r20"], ents, big),
          "r10": cmp(blend["r10"], rec["r10"], ents)}

    pos = {e["episode_id"]: e["episode_id"].split("|")[1] for e in eps}
    pairs = differ = 0
    shared20 = []
    for a, b in itertools.combinations(eps, 2):
        if pos[a["episode_id"]] != pos[b["episode_id"]]:
            continue
        ra, rb = pred["RecExp2y"][a["episode_id"]], pred["RecExp2y"][b["episode_id"]]
        common = set(ra) & set(rb)
        pairs += 1
        differ += [t for t in ra if t in common] != [t for t in rb if t in common]
        shared20.append(len(set(ra[:20]) & set(rb[:20])))
    order_check = {"same_release_pairs": pairs, "pairs_ordering_shared_techniques_differently": int(differ),
                   "mean_shared_in_top20": float(np.mean(shared20))}
    return h1, bl, order_check, eps


def random_split_diff(eps):
    groups = {e["entity"] for e in eps}
    per = defaultdict(list)
    for run in json.loads((H.OUT_DIR / "random_split.json").read_text()):
        if run["snapshot"] == "20.0" and run["par_only"]:
            for r in run["rows"]:
                if r["g"] in groups:
                    per[r["g"]].append(r["RecExp2y"] - r["TopTech"])
    m = {g: float(np.mean(v)) for g, v in per.items()}
    g = sorted(m)
    return S.paired([m[x] for x in g], [0.0] * len(g), g)  # same resampling as every other row


def random_ties(eps, draws=200, seed=7):
    dates = dict(H.RELEASES)
    cache, rng = {}, np.random.default_rng(seed)
    out = {"TopTech": [], "RecExp2y": []}
    for e in eps:
        v = e["episode_id"].split("|")[1].split("->")[0]
        if v not in cache:
            s = H.load_stix(v)
            links = {}
            for (g, t), c in s["gt"].items():
                k = (g, t.split(".")[0])
                if k not in links or c < links[k]:
                    links[k] = c
            techs = sorted({t.split(".")[0] for t in s["techs"]})
            ti = {t: i for i, t in enumerate(techs)}
            top, rec = np.zeros(len(techs)), np.zeros(len(techs))
            # summed in sorted link order, as the holdout's matrix sum does
            for (g, t), c in sorted(links.items()):
                if t in ti:
                    cd = H.parse_dt(c)
                    age = max(0.0, (H.parse_dt(dates[v]) - cd).total_seconds() / (365.25 * 86400)) if cd else 3.0
                    top[ti[t]] += 1
                    rec[ti[t]] += np.exp(-age / 2.0)
            cache[v] = (techs, {"TopTech": top, "RecExp2y": rec})
        techs, sc = cache[v]
        keep = np.array([i for i, t in enumerate(techs) if t not in set(e["known"])])
        targets = set(e["targets"])
        for m, s in sc.items():
            vals = []
            for _ in range(draws):
                o = np.lexsort((rng.random(len(keep)), -s[keep]))[:20]
                vals.append(sum(techs[keep[i]] in targets for i in o) / len(targets))
            out[m].append(float(np.mean(vals)))
    return S.paired(out["RecExp2y"], out["TopTech"], [e["entity"] for e in eps])


def tie_concentration():
    rows = json.loads((H.OUT_DIR / "arms_bc.json").read_text())["subtech"]["arm_b"]["episodes"]
    ents = [r["g"] for r in rows]
    out = {}
    for name, a, b, sign in [("corpus_term", "TIE_Top_S", "STIX_TopFrozen_S", -1), ("tie_wmf_minus_tie_top", "TIE_WMF_S", "TIE_Top_S", 1)]:
        x, y = [r[a] for r in rows], [r[b] for r in rows]
        d = np.array(x) - np.array(y)
        order = [int(i) for i in np.argsort(-sign * d, kind="mergesort")]
        r = rows[order[0]]
        out[name] = {"overall": cmp(x, y, ents), "wins": wtl(d),
                     "largest_episode": {"group": r["g"], "transition": r["rel"], "diff": float(d[order[0]]),
                                         "share": float(d[order[0]] / d.sum())},
                     "without_largest": cmp(x, y, ents, order[1:]), "without_3_largest": cmp(x, y, ents, order[3:])}
    return out


def cisa_and_forward():
    rows = [r for r in json.loads((H.OUT_DIR / "cisa_table.json").read_text())["rows"]
            if r["level"] == "subtech" and r["tier"] == "G_orig"]
    d = {r["actor"]: r["TIE_Top"] - r["TopTech"] for r in rows}
    big = max(d, key=d.get)
    fwd = S.read_jsonl(S.BENCH / "forecast_v21" / "RecExp2y_parent.jsonl")
    return ({"n": len(rows), "mean_diff": float(np.mean(list(d.values()))), "largest_advisory": big,
             "largest_share": float(d[big] / sum(d.values()))},
            {"groups_ranked": len(fwd),
             "manifest_sha256": hashlib.sha256((S.BENCH / "MANIFEST.json").read_bytes()).hexdigest()})


def ci(c):
    return f"{c['diff']:+.3f} [{c['ci95'][0]:+.3f}, {c['ci95'][1]:+.3f}]"


def wl(w):
    return f"{w['better']} better, {w['tied']} tied, {w['worse']} worse"


def main():
    H.log_run("start", step="posthoc_checks")
    h1, bl, order_check, eps = h1_and_blend()
    rs, ties, conc = random_split_diff(eps), random_ties(eps), tie_concentration()
    cisa, fwd = cisa_and_forward()
    res = {"h1": h1, "blend_minus_recency": bl, "random_split_parent_v20": rs, "h1_random_tie_break": ties,
           "concentration": conc, "recency_order": order_check, "cisa_subtech": cisa, "forward_forecast": fwd}
    (H.OUT_DIR / "posthoc_checks.json").write_text(json.dumps(res, indent=1) + "\n")

    hk, lw = h1["hits_top20"], h1["link_weighted"]
    L = ["# Post-hoc descriptive checks", "",
         "Computed after the analysis plan was frozen. No test is added and no correction applies. "
         "Brackets are 95% intervals that resample groups (B = 2000, seed 7). Differences are Recall@20 unless named.", "",
         "## 1. H1: RecExp2y - TopTechniques, parent, t = 4..9", "",
         f"{h1['n_episodes']} episodes, {h1['n_groups']} groups, {h1['n_links']} new links "
         f"(median {h1['links_per_episode']['median']:g} per episode, range {h1['links_per_episode']['min']} to {h1['links_per_episode']['max']}).", "",
         "| Model | R@10 | R@20 | R@50 | NDCG@20 |", "|---|---|---|---|---|"]
    L += [f"| {m} | " + " | ".join(f"{h1['means'][m][k]:.3f}" for k in METRICS) + " |" for m in MODELS]
    L += ["", "| Check | Result |", "|---|---|",
          f"| Episodes | {wl(h1['wins'])} |",
          f"| Share of the summed gain from the 3 best episodes | {h1['top3_share']:.1%} |",
          f"| Without those 3 | {ci(h1['without_top3'])} |",
          f"| Without the 3 best and 3 worst | {ci(h1['without_3_best_3_worst'])} |",
          f"| Episodes with 5+ new links ({h1['five_plus_links_r20']['n_episodes']}), R@20 | {ci(h1['five_plus_links_r20'])} |",
          f"| Same episodes, R@10 | {ci(h1['five_plus_links_r10'])} |"]
    L += [f"| All episodes, {k} | {ci(h1['diff_by_metric'][k])} |" for k in METRICS]
    L += [f"| New links in the top 20 | {hk['RecExp2y']} vs {hk['TopTech']} of {h1['n_links']} |",
          f"| Link-weighted recall | {lw['RecExp2y']:.3f} vs {lw['TopTech']:.3f} |",
          f"| Hits gained and lost against TopTechniques | {h1['hits_gained']} gained, {h1['hits_lost']} lost |",
          f"| Gained hits on {', '.join(RESOURCE_DEV)} | {h1['gained_resource_development']} of {h1['hits_gained']} |",
          f"| Ties broken at random | {ci(ties)} |", "",
          "Three best episodes: " + "; ".join(f"{x['episode']} ({x['new_links']} new, {x['diff']:+.2f})" for x in h1["top3_episodes"]) + ".", "",
          "## 2. TunedBlend - RecExp2y", "",
          f"{wl(bl['wins'])}. Episodes with 5+ new links: {ci(bl['five_plus_links_r20'])}. R@10: {ci(bl['r10'])}.", "",
          "## 3. Random split, v20.0, parent: RecExp2y - TopTechniques", "",
          f"{ci(rs)} over {rs['n_entities']} groups (mean of 5 seeds per group). The upper bound is close to zero.", "",
          "## 4. Concentration, sub-technique, post-cutoff", ""]
    for name, c in conc.items():
        b = c["largest_episode"]
        L += [f"- {name}: {ci(c['overall'])}; {wl(c['wins'])} (better = positive). Largest episode {b['group']} {b['transition']} "
              f"carries {b['share']:.0%}; without it {ci(c['without_largest'])}; without the 3 largest {ci(c['without_3_largest'])}."]
    L += ["", "## 5. Recency order, CISA comparison, forward forecast", "",
          f"- {order_check['pairs_ordering_shared_techniques_differently']} of {order_check['same_release_pairs']} same-release episode pairs "
          f"order their shared techniques differently under RecExp2y (top-50 lists); their top 20 share {order_check['mean_shared_in_top20']:.1f} on average.",
          f"- CISA, sub-technique, {cisa['n']} group advisories: TIE_Top - TopTechniques {cisa['mean_diff']:+.3f}; "
          f"{cisa['largest_advisory']} supplies {cisa['largest_share']:.0%} of it.",
          f"- Forward forecast: {fwd['groups_ranked']} groups. SHA-256 of bench/MANIFEST.json: `{fwd['manifest_sha256']}`.", ""]
    (H.OUT_DIR / "posthoc_checks.md").write_text("\n".join(L))
    H.log_run("end", step="posthoc_checks", outputs=["forecast/results/posthoc_checks.json", "forecast/results/posthoc_checks.md"])
    print("\n".join(L))


if __name__ == "__main__":
    main()
