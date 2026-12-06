"""Arms B and C of the pre-specified analysis (see forecast/FREEZE.md).

Arm B: decompose frozen TIE's gap to STIX popularity on the post-cutoff window
into vocabulary, staleness and corpus terms.
Arm C: recency + item-cosine blend with score scaling and weight chosen only on
earlier transitions; compared with RecExp2y against a 0.02 Recall@20 margin.

Called once per level (parent / sub-technique) from holdout.main().
"""
import numpy as np

SCALINGS = ("r", "mm", "zs")  # rank percentile, min-max, z-score (order = tie-break order)
MARGIN = 0.02


def _eval_restricted(t_idx, sc_mat, trans, scored, eval_ranking, S_mask):
    """Recall@k with candidates and new links restricted to the shared vocabulary S_mask."""
    v0, v1, e0, clean, _ = trans[t_idx]
    sd = scored[t_idx]
    g2i, t2i, known = sd["g2i"], sd["t2i"], sd["known"]
    out = {}
    for g, pos in sorted(clean.items()):
        if g not in g2i:
            continue
        gi = g2i[g]
        pidx = [t2i[t] for t in pos if t in t2i and not known[gi, t2i[t]] and S_mask[t2i[t]]]
        if not pidx:
            continue
        # Candidates outside S are pushed below every candidate inside S (known stay excluded).
        sv = np.where(S_mask, sc_mat[gi].astype(np.float64), -1e17)
        r10, r20, r50, ndcg, h20, npos, pr = eval_ranking(sv, known[gi], pidx)
        out[g] = r20
    return out


def arm_b(par_only, trans, scored, snaps, tm, eval_t, eval_ranking, paired_stats):
    tie_vocab = set(tm["t2i"].keys())
    # STIX popularity frozen at v15.1 (count of groups using each technique)
    frozen_counts = {}
    for (g, t), _ in snaps["15.1"]["gt"].items():
        key = t.split(".")[0] if par_only else t
        frozen_counts.setdefault(key, set()).add(g)
    frozen_counts = {k: len(v) for k, v in frozen_counts.items()}

    ep = []  # one dict per episode kept
    dropped = 0
    for t in range(6, 10):
        sd = scored[t]
        t2i = sd["t2i"]
        nT = len(t2i)
        S_mask = np.zeros(nT, dtype=bool)
        frozen_vec = np.zeros(nT)
        for tech, ti in t2i.items():
            S_mask[ti] = tech in tie_vocab
            frozen_vec[ti] = frozen_counts.get(tech, 0)
        nG = sd["known"].shape[0]
        frozen_sc = np.broadcast_to(frozen_vec, (nG, nT)).copy()

        all_top = {r["g"]: r["r20"] for r in eval_t(t, sd["TopTech"])}
        all_tie = {r["g"]: r["r20"] for r in eval_t(t, sd["TIE_Top"])}
        s_top = _eval_restricted(t, sd["TopTech"], trans, scored, eval_ranking, S_mask)
        s_tie = _eval_restricted(t, sd["TIE_Top"], trans, scored, eval_ranking, S_mask)
        s_frz = _eval_restricted(t, frozen_sc, trans, scored, eval_ranking, S_mask)
        s_wmf = _eval_restricted(t, sd["TIE_WMF"], trans, scored, eval_ranking, S_mask)
        rel = f"{sd['v0']}->{sd['v1']}"
        for g in all_top:
            if g not in s_top:
                dropped += 1
                continue
            ep.append({
                "t": t, "rel": rel, "g": g,
                "TIE_Top_all": all_tie[g], "STIX_Top_all": all_top[g],
                "TIE_Top_S": s_tie[g], "STIX_Top_S": s_top[g], "STIX_TopFrozen_S": s_frz[g],
                "TIE_WMF_S": s_wmf[g],
            })

    g_list = [e["g"] for e in ep]
    rel_list = [e["rel"] for e in ep]
    zeros = [0.0] * len(ep)
    total = [e["TIE_Top_all"] - e["STIX_Top_all"] for e in ep]
    shared = [e["TIE_Top_S"] - e["STIX_Top_S"] for e in ep]
    terms = {
        "total": total,
        "vocabulary": [a - b for a, b in zip(total, shared)],
        "staleness": [e["STIX_TopFrozen_S"] - e["STIX_Top_S"] for e in ep],
        "corpus": [e["TIE_Top_S"] - e["STIX_TopFrozen_S"] for e in ep],
        "tie_wmf_lift_S": [e["TIE_WMF_S"] - e["TIE_Top_S"] for e in ep],
    }
    stats = {k: paired_stats(v, zeros, g_list, rel_list) for k, v in terms.items()}
    return {"n_episodes": len(ep), "n_groups": len(set(g_list)), "n_dropped": dropped,
            "episodes": ep, "terms": stats}


def arm_c(trans, scored, eval_t, paired_stats, rows_rec2, lambda_grid, m_grid):
    T = len(trans)
    scale_keys = {"r": ("r_rec2", "r_cosj_rec"), "mm": ("mm_rec2", "mm_cosj_rec"), "zs": ("zs_rec2", "zs_cosj_rec")}

    def blend(t, s, lam):
        a, b = scale_keys[s]
        return (1.0 - lam) * scored[t][a] + lam * scored[t][b]

    def shrink(t, s, m):
        a, b = scale_keys[s]
        nk = scored[t]["n_known"]
        w = (nk / (nk + m))[:, None] if m > 0 else np.ones((len(nk), 1))
        return (1.0 - w) * scored[t][a] + w * scored[t][b]

    # Per-transition episode Recall@20 for every grid point
    lam_cache = {(s, lam): [[r["r20"] for r in eval_t(t, blend(t, s, lam))] for t in range(T)]
                 for s in SCALINGS for lam in lambda_grid}
    m_cache = {(s, m): [[r["r20"] for r in eval_t(t, shrink(t, s, m))] for t in range(T)]
               for s in SCALINGS for m in m_grid}

    def choose(cache, keys, t, default):
        if t == 0:
            return default
        best, best_s = None, -1.0
        for k in keys:  # iteration order fixes ties: scaling order, then smaller value
            vals = [v for p in range(t) for v in cache[k][p]]
            sc = float(np.mean(vals))
            if sc > best_s:
                best_s, best = sc, k
        return best

    lam_keys = [(s, lam) for s in SCALINGS for lam in lambda_grid]
    m_keys = [(s, m) for s in SCALINGS for m in m_grid]
    chosen_lam = [choose(lam_cache, lam_keys, t, ("r", 0.5)) for t in range(T)]
    chosen_m = [choose(m_cache, m_keys, t, ("r", 20.0)) for t in range(T)]
    per_scaling = {s: [choose(lam_cache, [(s, lam) for lam in lambda_grid], t, (s, 0.5)) for t in range(T)]
                   for s in SCALINGS}

    def rows_for(chosen, fn):
        return [eval_t(t, fn(t, *chosen[t])) for t in range(T)]

    out = {"chosen_blend": chosen_lam, "chosen_shrink": chosen_m, "chosen_per_scaling": per_scaling}
    model_rows = {
        "TunedBlend": rows_for(chosen_lam, blend),
        "TunedShrink": rows_for(chosen_m, shrink),
    }
    for s in SCALINGS:
        model_rows[f"TunedLambda_{s}"] = rows_for(per_scaling[s], blend)

    windows = {"primary_t4_9": range(4, 10), "post_cutoff_t6_9": range(6, 10)}
    res = {}
    for wname, tr in windows.items():
        base = [r for t in tr for r in rows_rec2[t]]
        g_list = [r["g"] for r in base]
        rel_list = [r["rel"] for r in base]
        b20 = [r["r20"] for r in base]
        res[wname] = {}
        for name, rows in model_rows.items():
            a20 = [r["r20"] for t in tr for r in rows[t]]
            assert [r["g"] for t in tr for r in rows[t]] == g_list
            st = paired_stats(a20, b20, g_list, rel_list)
            lo, hi = st["grp_ci"]
            st["verdict_vs_margin"] = ("adds less than margin" if hi < MARGIN
                                       else "adds a gain" if lo > 0 else "inconclusive")
            st["mean_r20"] = float(np.mean(a20))
            res[wname][name] = st
        res[wname]["RecExp2y_mean_r20"] = float(np.mean(b20))
    out["vs_RecExp2y"] = res
    out["margin"] = MARGIN
    out["rows"] = {k: v for k, v in model_rows.items()}
    return out
