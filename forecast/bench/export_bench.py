"""Build the benchmark files from the raw data and check them against the frozen results.

Usage: uv run python forecast/bench/export_bench.py

Needs data/raw/ (see forecast/fetch_data.py). Writes, under forecast/bench/:
  episodes/groups_{parent,subtech}.jsonl   one line per (group, transition) episode, t = 0..9
  episodes/cisa_{parent,subtech}.jsonl     one line per CISA advisory (illustration only)
  baselines/<model>_<file>.jsonl           top-50 rankings of the reference models
  forecast_v21/<model>_{parent,subtech}.jsonl  rankings from ATT&CK 20.1 for every group, before v21 exists
  MANIFEST.json                            SHA-256 of every file above and of the inputs

The episode rules and the models reuse forecast/holdout.py, forecast/arms_bc.py and
forecast/cisa_table.py. Before writing anything, the script recomputes every reference
model's Recall@20 and target ranks per episode and requires them to equal
forecast/results/holdout_results.json, arms_bc.json and cisa_table.json exactly.
"""
import hashlib, json, pathlib, sys
from collections import defaultdict
import numpy as np

FC = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(FC))
import holdout as H  # noqa: E402
HOLDOUT = list(H.RELEASES)  # the eleven holdout releases; importing cisa_table widens H.RELEASES
import cisa_table as C  # noqa: E402
from arms_bc import SCALINGS  # noqa: E402

BENCH = FC / "bench"
RES = FC / "results"
TOPK = 50
NORMS = {"r": H.avg_rank_pct, "mm": H.minmax_norm, "zs": H.zscore_norm}
FWD = ("20.1", "2026-11-05")  # forecast origin; release date from attack-stix-data index.json


def windows(t):
    w = ["warmup"] if t < 4 else ["primary"]
    if t >= 6:
        w.append("post_cutoff")
    return w


def project(d, par):
    if not par:
        return d
    p = {}
    for (e, t), c in d.items():
        k = (e, t.split(".")[0])
        if k not in p or c < p[k]:
            p[k] = c
    return p


def mats(snap, par):
    """Matrices exactly as in holdout.main: rows sorted, ages in years with 3.0 for a missing date."""
    dt0 = snap["date"]
    techs = sorted({t.split(".")[0] if par else t for t in snap["techs"]})
    t2i = {t: i for i, t in enumerate(techs)}
    out = {"techs": techs, "t2i": t2i}
    for key in ("gt", "st", "ct"):
        ed = project(snap[key], par)
        rows = sorted({e for e, _ in ed})
        r2i = {r: i for i, r in enumerate(rows)}
        M = np.zeros((len(rows), len(techs)))
        A = np.zeros_like(M)
        for (e, t), c in ed.items():
            if t in t2i:
                M[r2i[e], t2i[t]] = 1.0
                cd = H.parse_dt(c)
                A[r2i[e], t2i[t]] = max(0.0, (dt0 - cd).total_seconds() / (365.25 * 86400)) if cd else 3.0
        out[key] = (r2i, M, A, ed)
    _, M, A, _ = out["gt"]
    MJ = np.vstack([out[k][1] for k in ("gt", "st", "ct")])
    Mj_n = MJ / np.maximum(np.linalg.norm(MJ, axis=0, keepdims=True), 1e-9)
    sim_j = Mj_n.T @ Mj_n
    np.fill_diagonal(sim_j, 0.0)
    out["TopTech"] = M.sum(axis=0)
    out["RecExp2y"] = (M * np.exp(-A / 2.0)).sum(axis=0)
    out["CosJ_rec"] = (M * np.exp(-A / 2.5)) @ sim_j  # one row per group
    return out


def tie_scores(tm, t2i, known):
    k, a, r = tm["cfg"]
    s2t = {ti: tm["t2i"][t] for t, ti in t2i.items() if t in tm["t2i"]}
    wmf = H.fold_in_wals(tm["V_wmf"], [s2t[ti] for ti in np.flatnonzero(known) if ti in s2t], alpha=a, reg=r, mitre_exact=False)
    top, w = np.full(len(t2i), -1e6), np.full(len(t2i), -1e6)
    for ti, tti in s2t.items():
        top[ti], w[ti] = tm["pop"][tti], wmf[tti]
    return top, w


def ranking(score, known, techs):
    sv = score.copy()
    sv[known] = -1e18
    order = np.argsort(-sv, kind="mergesort")
    return [techs[i] for i in order[:TOPK]]


def entity_scores(sm, gi, known, tm, with_tie):
    """Base scores of one group, plus the three normalisations used by the tuned blend."""
    sc = {"TopTech": sm["TopTech"], "RecExp2y": sm["RecExp2y"]}
    if with_tie:
        sc["TIE_Top"], sc["TIE_WMF"] = tie_scores(tm, sm["t2i"], known)
    cos = sm["CosJ_rec"][gi]
    norm = {s: (NORMS[s](sm["RecExp2y"], known), NORMS[s](cos, known)) for s in SCALINGS}
    return sc, norm


def blend(norm, s, lam):
    a, b = norm[s]
    return (1.0 - lam) * a + lam * b


def build_level(par, snaps, tm, chosen_frozen):
    level = "parent" if par else "subtech"
    vers = [v for v, _ in HOLDOUT]
    episodes, rank = [], defaultdict(dict)  # rank[model][episode_id] = top-50 list
    check = defaultdict(list)  # (model, t) -> list of (g, r20, pr) in eval order
    lam_r20 = defaultdict(lambda: defaultdict(list))  # (s, lam) -> t -> r20 list, for the forward choice
    for t in range(len(vers) - 1):
        v0, v1 = vers[t], vers[t + 1]
        s0, s1 = snaps[v0], snaps[v1]
        sm = mats(s0, par)
        r2i, M, _, e0 = sm["gt"]
        e1 = project(s1["gt"], par)
        tset0 = set(sm["techs"])
        clean = defaultdict(list)
        for (g, tq), c in e1.items():
            if (g, tq) not in e0 and g in r2i and tq in tset0:
                cd = H.parse_dt(c)
                if cd is None or cd >= s0["date"]:
                    clean[g].append((tq, c))
        for g, pos in sorted(clean.items()):
            gi = r2i[g]
            known = M[gi] > 0
            pos = [(tq, c) for tq, c in pos if not known[sm["t2i"][tq]]]
            if not pos:
                continue
            pidx = [sm["t2i"][tq] for tq, _ in pos]
            eid = f"{g}|{v0}->{v1}"
            ttargets = sorted(pos)
            episodes.append({
                "episode_id": eid, "entity": g, "entity_type": "group", "level": level, "t": t,
                "windows": windows(t), "release_from": v0, "release_to": v1,
                "release_from_date": dict(HOLDOUT)[v0],
                "known": [sm["techs"][i] for i in np.flatnonzero(known)],
                "candidates": [sm["techs"][i] for i in np.flatnonzero(~known)],
                "targets": [x for x, _ in ttargets],
                "target_created": [c[:10] for _, c in ttargets],
            })
            sc, norm = entity_scores(sm, gi, known, tm, with_tie=t >= 6)
            s, lam = chosen_frozen[t]
            sc["TunedBlend"] = blend(norm, s, lam)
            for m, v in sc.items():
                r = H.eval_ranking(v, known, pidx)
                check[(m, t)].append((g, r[1], r[6]))
                rank[m][eid] = ranking(v, known, sm["techs"])
            for s_ in SCALINGS:
                for lam_ in H.LAMBDA_GRID:
                    lam_r20[(s_, lam_)][t].append(H.eval_ranking(blend(norm, s_, lam_), known, pidx)[1])
    return episodes, rank, check, lam_r20


def choose(lam_r20, upto):
    """Same rule as arms_bc.arm_c: best mean Recall@20 over transitions 0..upto-1; ties keep the first key."""
    best, best_s = None, -1.0
    for s in SCALINGS:
        for lam in H.LAMBDA_GRID:
            sc = float(np.mean([v for p in range(upto) for v in lam_r20[(s, lam)][p]]))
            if sc > best_s:
                best_s, best = sc, (s, lam)
    return best


def verify_groups(level, check, lam_r20, chosen_frozen):
    hr = json.loads((RES / "holdout_results.json").read_text())["modes"][level]["rows"]
    ac = json.loads((RES / "arms_bc.json").read_text())[level]["arm_c"]
    ref = {m: hr[m] for m in ("TopTech", "RecExp2y", "TIE_Top", "TIE_WMF")}
    ref["TunedBlend"] = ac["rows"]["TunedBlend"]
    n = 0
    for m, per_t in ref.items():
        for t, rows in enumerate(per_t):
            assert not rows or (m, t) in check, f"{level} {m} t={t}: frozen rows not rebuilt"
    for (m, t), got in check.items():
        exp = [(r["g"], r["r20"], r["pr"]) for r in ref[m][t]]
        assert got == exp, f"{level} {m} t={t}: per-episode mismatch with the frozen results"
        n += len(got)
    for t in range(1, 10):
        assert list(choose(lam_r20, t)) == list(chosen_frozen[t]), f"{level} t={t}: blend choice differs from arms_bc.json"
    print(f"  {level}: {n} model-episode rows match the frozen results; blend choices match")


def build_cisa(par, tm):
    level = "parent" if par else "subtech"
    plan = {aid: C.scoring_release(date) for aid, _, _, date, _, _ in C.COHORT}
    snaps = {v: H.load_stix(v) for v in sorted({u for _, u in plan.values()})}
    sms = {v: C.snapshot_mats(s, par) for v, s in snaps.items()}
    frozen = {(r["advisory"], r["level"]): r for r in json.loads((RES / "cisa_table.json").read_text())["rows"]}
    episodes, rank = [], defaultdict(dict)
    for aid, actor, eid, date, tier, note in C.COHORT:
        required, used = plan[aid]
        sm = sms[used]
        t2i, techs = sm["t2i"], sm["techs"]
        r2i, M, _ = sm["G"] if eid.startswith("G") else sm["S"]
        known = M[r2i[eid]] > 0
        adv = C.advisory_techniques(aid, par, aid == "AA24-190A")
        pidx = [t2i[x] for x in adv if x in t2i and not known[t2i[x]]]
        if not pidx:
            continue
        top, wmf = tie_scores(tm, t2i, known)
        sc = {"TopTech": sm["TopTech"], "RecExp2y": sm["RecExp2y"], "TIE_Top": top, "TIE_WMF": wmf}
        ep_id = f"{aid}|{eid}|{used}"
        fr = frozen[(aid, level)]
        for m, v in sc.items():
            r20 = H.eval_ranking(v, known, pidx)[1]
            assert r20 == fr[m], f"CISA {aid} {level} {m}: {r20} != frozen {fr[m]}"
            rank[m][ep_id] = ranking(v, known, techs)
        episodes.append({
            "episode_id": ep_id, "entity": eid, "entity_type": "group" if eid.startswith("G") else "software",
            "level": level, "advisory": aid, "actor": actor, "advisory_page_date": date, "tier": tier,
            "windows": ["cisa_group_original"] if tier == "G_orig" else ["cisa_other"],
            "release_from": used, "release_from_date": dict(C.RELEASE_DATES)[used],
            "known": [techs[i] for i in np.flatnonzero(known)],
            "candidates": [techs[i] for i in np.flatnonzero(~known)],
            "targets": sorted(techs[i] for i in pidx),
        })
    print(f"  cisa {level}: {len(episodes)} advisories match the frozen table")
    return episodes, rank


def forward(par, tm, lam_r20):
    """Rankings from ATT&CK 20.1 for every group in it, made before v21 exists."""
    snap = H.load_stix(FWD[0])
    sm = mats(snap, par)
    r2i, M, _, _ = sm["gt"]
    s, lam = choose(lam_r20, 10)
    rank = defaultdict(dict)
    for g, gi in sorted(r2i.items()):
        known = M[gi] > 0
        sc, norm = entity_scores(sm, gi, known, tm, with_tie=True)
        sc["TunedBlend"] = blend(norm, s, lam)
        for m, v in sc.items():
            rank[m][g] = ranking(v, known, sm["techs"])
    return rank, {"scaling": s, "lambda": lam}


def write_jsonl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    assert FWD in C.RELEASE_DATES and len(HOLDOUT) == 11
    H.log_run("start", step="export_bench")
    snaps = {v: H.load_stix(v) for v, _ in HOLDOUT}
    ac = json.loads((RES / "arms_bc.json").read_text())
    fwd_cfg = {}
    for par in (True, False):
        level = "parent" if par else "subtech"
        tm = C.fit_tie(par)
        chosen = [tuple(x) for x in ac[level]["arm_c"]["chosen_blend"]]
        episodes, rank, check, lam_r20 = build_level(par, snaps, tm, chosen)
        verify_groups(level, check, lam_r20, chosen)
        write_jsonl(BENCH / f"episodes/groups_{level}.jsonl", episodes)
        for m, r in rank.items():
            write_jsonl(BENCH / f"baselines/{m}_groups_{level}.jsonl",
                        [{"episode_id": e, "ranking": x} for e, x in r.items()])
        cep, crank = build_cisa(par, tm)
        write_jsonl(BENCH / f"episodes/cisa_{level}.jsonl", cep)
        for m, r in crank.items():
            write_jsonl(BENCH / f"baselines/{m}_cisa_{level}.jsonl",
                        [{"episode_id": e, "ranking": x} for e, x in r.items()])
        frank, fwd_cfg[level] = forward(par, tm, lam_r20)
        for m, r in frank.items():
            write_jsonl(BENCH / f"forecast_v21/{m}_{level}.jsonl",
                        [{"entity": g, "release_from": FWD[0], "level": level, "ranking": x} for g, x in r.items()])

    dm = json.loads((FC / "data_manifest.json").read_text())
    rels = {v for v, _ in HOLDOUT} | {FWD[0]} | {C.scoring_release(c[3])[1] for c in C.COHORT}
    used = {f"enterprise-attack-{v}.json" for v in rels}
    files = sorted(p for d in ("episodes", "baselines", "forecast_v21") for p in (BENCH / d).glob("*.jsonl"))
    manifest = {
        "top_k": TOPK,
        "forecast_v21": {"origin_release": FWD[0], "origin_release_date": FWD[1],
                         "tuned_blend_choice": fwd_cfg,
                         "note": "Made before ATT&CK v21 was published. Score with the group episode rules, release_from = 20.1."},
        "inputs": {"attack_stix": {k: v for k, v in dm["attack_stix"].items() if k in used},
                   "tie_42542d30": dm["tie_42542d30"], "cisa": dm["cisa"]},
        "files": {str(p.relative_to(BENCH)): sha(p) for p in files},
    }
    (BENCH / "MANIFEST.json").write_text(json.dumps(manifest, indent=1) + "\n")
    print(f"wrote {len(files)} files and MANIFEST.json")
    H.log_run("end", step="export_bench", outputs=["forecast/bench/MANIFEST.json"])


if __name__ == "__main__":
    main()
