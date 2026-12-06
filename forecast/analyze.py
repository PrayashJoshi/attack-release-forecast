"""Primary hypotheses H1-H3 (Holm) and arm A estimands, as fixed in forecast/FREEZE.md.

Reads forecast/results/{holdout_results,arms_bc,random_split}.json and writes
forecast/results/summary.json and summary.md. Zero LLM calls.
"""
import json, sys, pathlib
from collections import defaultdict
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import holdout as H  # noqa: E402

RES = H.OUT_DIR


def window_rows(rows_all, model, t_range):
    return [r for t in t_range for r in rows_all[model][t]]


def paired(rows_all, a, b, t_range):
    ra, rb = window_rows(rows_all, a, t_range), window_rows(rows_all, b, t_range)
    assert [(r["t"], r["g"]) for r in ra] == [(r["t"], r["g"]) for r in rb]
    st = H.paired_stats([r["r20"] for r in ra], [r["r20"] for r in rb], [r["g"] for r in ra], [r["rel"] for r in ra])
    st["mean_a"] = float(np.mean([r["r20"] for r in ra]))
    st["mean_b"] = float(np.mean([r["r20"] for r in rb]))
    return st


def holm(pvals):
    order = sorted(range(len(pvals)), key=lambda i: pvals[i])
    m = len(pvals)
    adj = [0.0] * m
    running = 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvals[i]))
        adj[i] = running
    return adj


def group_boot(values_by_group, seed=7, B=2000):
    g = sorted(values_by_group)
    v = np.array([values_by_group[k] for k in g])
    rng = np.random.default_rng(seed)
    bi = rng.integers(0, len(v), size=(B, len(v)))
    lo, hi = np.quantile(v[bi].mean(axis=1), [0.025, 0.975]).tolist()
    return {"mean": float(v.mean()), "grp_ci": [lo, hi], "n_groups": len(v)}


def arm_a(hold, rs, level, snapshot):
    rows_all = hold["modes"][level]["rows_all"]
    # Time-ordered per-group lift of WALS_J over TopTech, primary window t = 4..9
    lt = defaultdict(list)
    for a, b in zip(window_rows(rows_all, "WALS_J", range(4, 10)), window_rows(rows_all, "TopTech", range(4, 10))):
        lt[a["g"]].append(a["r20"] - b["r20"])
    L_time = {g: float(np.mean(v)) for g, v in lt.items()}
    # Random-split per-group lift, mean over seeds
    lr = defaultdict(list)
    per_model = defaultdict(lambda: defaultdict(list))
    for job in rs:
        if job["snapshot"] != snapshot or ("parent" if job["par_only"] else "subtech") != level:
            continue
        for x in job["rows"]:
            lr[x["g"]].append(x["WALS_J"] - x["TopTech"])
            for m in ("TopTech", "RecExp2y", "CosJ_rec", "WALS_G", "WALS_J", "BPR_G", "Blend"):
                per_model[m][x["g"]].append(x[m])
    L_rand = {g: float(np.mean(v)) for g, v in lr.items()}
    prim = sorted(set(L_time) & set(L_rand))
    out = {
        "snapshot": snapshot, "level": level,
        "primary_groups": len(prim), "time_groups_missing_in_snapshot": sorted(set(L_time) - set(L_rand)),
        "diff_in_diff": group_boot({g: L_rand[g] - L_time[g] for g in prim}),
        "L_rand_primary_groups": group_boot({g: L_rand[g] for g in prim}),
        "L_time_primary_groups": group_boot({g: L_time[g] for g in prim}),
        "L_rand_all_groups": group_boot(L_rand),
        "random_split_mean_r20_primary_groups": {m: float(np.mean([np.mean(d[g]) for g in prim])) for m, d in per_model.items()},
        "random_split_mean_r20_all_groups": {m: float(np.mean([np.mean(v) for v in d.values()])) for m, d in per_model.items()},
        "chosen": [j["chosen"] for j in rs if j["snapshot"] == snapshot and ("parent" if j["par_only"] else "subtech") == level],
    }
    lo = out["diff_in_diff"]["grp_ci"][0]
    out["verdict"] = "random split flatters factorization" if lo > 0 else "not shown"
    return out


def main():
    H.log_run("start", step="analyze")
    hold = json.loads((RES / "holdout_results.json").read_text())
    arms = json.loads((RES / "arms_bc.json").read_text())
    rs = json.loads((RES / "random_split.json").read_text())

    par = hold["modes"]["parent"]["rows_all"]
    h1 = paired(par, "RecExp2y", "TopTech", range(4, 10))
    h2 = paired(par, "WALS_J", "TopTech", range(4, 10))
    h3 = arms["subtech"]["arm_b"]["terms"]["corpus"]
    ps = [h1["wilcoxon_grp_p"], h2["wilcoxon_grp_p"], h3["wilcoxon_grp_p"]]
    adj = holm(ps)
    hyp = {
        "H1_RecExp2y_minus_TopTech_parent_t4_9": {**h1, "holm_p": adj[0],
            "supported": bool(adj[0] < 0.05 and h1["diff"] > 0)},
        "H2_WALS_J_minus_TopTech_parent_t4_9": {**h2, "holm_p": adj[1],
            "no_evidence_factorization_beats_popularity": bool(not (adj[1] < 0.05 and h2["diff"] > 0))},
        "H3_corpus_share_subtech_t6_9": {**h3, "holm_p": adj[2],
            "supported": bool(adj[2] < 0.05 and h3["diff"] < 0)},
    }
    armA = {f"{lvl}_{snap}": arm_a(hold, rs, lvl, snap) for lvl in ("parent", "subtech") for snap in ("20.0", "14.1")}
    summary = {"hypotheses": hyp, "arm_a": armA,
               "arm_b": {lvl: {k: v for k, v in arms[lvl]["arm_b"].items() if k != "episodes"} for lvl in arms},
               "arm_c": {lvl: {"vs_RecExp2y": arms[lvl]["arm_c"]["vs_RecExp2y"], "chosen_blend": arms[lvl]["arm_c"]["chosen_blend"],
                               "chosen_shrink": arms[lvl]["arm_c"]["chosen_shrink"], "margin": arms[lvl]["arm_c"]["margin"]} for lvl in arms}}
    # Arm C secondary: Holm within the three single-scaling blends, per level and window
    for lvl in summary["arm_c"]:
        for w, d in summary["arm_c"][lvl]["vs_RecExp2y"].items():
            names = [n for n in ("TunedLambda_r", "TunedLambda_mm", "TunedLambda_zs") if n in d]
            adj3 = holm([d[n]["wilcoxon_grp_p"] for n in names])
            for n, a in zip(names, adj3):
                d[n]["holm_p_within_scalings"] = a
    (RES / "summary.json").write_text(json.dumps(summary, indent=1))

    L = ["# Results summary (generated by forecast/analyze.py)", "", "## Primary hypotheses (Holm over H1-H3; group-level Wilcoxon; group-clustered 95% CI)", ""]
    L.append("| Hypothesis | A | B | Difference | 95% CI | p (group) | Holm p | Verdict |")
    L.append("|---|---|---|---|---|---|---|---|")
    for k, v in hyp.items():
        verdict = v.get("supported", v.get("no_evidence_factorization_beats_popularity"))
        a = f"{v['mean_a']:.3f}" if "mean_a" in v else "-"
        b = f"{v['mean_b']:.3f}" if "mean_b" in v else "-"
        L.append(f"| {k} | {a} | {b} | {v['diff']:+.3f} | [{v['grp_ci'][0]:+.3f}, {v['grp_ci'][1]:+.3f}] | {v['wilcoxon_grp_p']:.3f} | {v['holm_p']:.3f} | {verdict} |")
    L += ["", "## Arm A: random split vs time order (WALS_J - TopTech, per group)", "",
          "| Level, snapshot | Groups | L_rand | L_time | L_rand - L_time [95% CI] | Verdict |", "|---|---|---|---|---|---|"]
    for k, v in armA.items():
        d = v["diff_in_diff"]
        L.append(f"| {k} | {v['primary_groups']} | {v['L_rand_primary_groups']['mean']:+.3f} | {v['L_time_primary_groups']['mean']:+.3f} | "
                 f"{d['mean']:+.3f} [{d['grp_ci'][0]:+.3f}, {d['grp_ci'][1]:+.3f}] | {v['verdict']} |")
    L += ["", "## Arm B: frozen TIE gap decomposition (t = 6..9)", "", "| Level | Term | Diff | 95% CI | p (group) |", "|---|---|---|---|---|"]
    for lvl in ("subtech", "parent"):
        b = summary["arm_b"][lvl]
        for term, st in b["terms"].items():
            L.append(f"| {lvl} (n={b['n_episodes']}, dropped {b['n_dropped']}) | {term} | {st['diff']:+.3f} | [{st['grp_ci'][0]:+.3f}, {st['grp_ci'][1]:+.3f}] | {st['wilcoxon_grp_p']:.3f} |")
    L += ["", "## Arm C: personalisation gain over RecExp2y (margin 0.02)", "", "| Level, window | Model | R@20 | Diff | 95% CI | Verdict |", "|---|---|---|---|---|---|"]
    for lvl in ("parent", "subtech"):
        for w, d in summary["arm_c"][lvl]["vs_RecExp2y"].items():
            for name, st in d.items():
                if isinstance(st, dict):
                    L.append(f"| {lvl}, {w} | {name} | {st['mean_r20']:.3f} | {st['diff']:+.3f} | [{st['grp_ci'][0]:+.3f}, {st['grp_ci'][1]:+.3f}] | {st['verdict_vs_margin']} |")
    (RES / "summary.md").write_text("\n".join(L) + "\n")
    print("\n".join(L))
    H.log_run("end", step="analyze", outputs=["forecast/results/summary.json", "forecast/results/summary.md"])


if __name__ == "__main__":
    main()
