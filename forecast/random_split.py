"""Arm A of forecast/FREEZE.md: random 20% split on a single ATT&CK snapshot.

Same corpus (STIX), same models and scorer as the time-ordered holdout, so the
split type is the only thing that changes. For each group with at least 2
links, round(20%) of its links (at least 1) are held out; seeds 0-4. A further
20% of each group's training links is a validation set used to choose the
WALS/BPR configuration and the blend weight; the chosen configuration is then
refitted on all training links. Zero LLM calls.
"""
import json, sys, pathlib, time
from concurrent.futures import ProcessPoolExecutor
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import holdout as H  # noqa: E402

SNAPSHOTS = ["20.0", "14.1"]  # primary, secondary
SEEDS = [0, 1, 2, 3, 4]


def project(d, par_only):
    if not par_only:
        return dict(d)
    p = {}
    for (e, t), c in d.items():
        pt = t.split(".")[0]
        if (e, pt) not in p or c < p[(e, pt)]:
            p[(e, pt)] = c
    return p


def build(snap, par_only):
    dt0 = snap["date"]
    techs = sorted(set(t.split(".")[0] if par_only else t for t in snap["techs"]))
    t2i = {t: i for i, t in enumerate(techs)}
    gt, st, ct = (project(snap[k], par_only) for k in ("gt", "st", "ct"))

    def mat(ed):
        rows = sorted({e for (e, t) in ed if t in t2i})
        r2i = {r: i for i, r in enumerate(rows)}
        M = np.zeros((len(rows), len(techs)))
        A = np.zeros_like(M)
        for (e, t), c in ed.items():
            if t in t2i:
                M[r2i[e], t2i[t]] = 1.0
                cd = H.parse_dt(c)
                A[r2i[e], t2i[t]] = max(0.0, (dt0 - cd).total_seconds() / (365.25 * 86400)) if cd else 3.0
        return rows, M, A

    groups, M, A = mat(gt)
    _, MS, _ = mat(st)
    _, MC, _ = mat(ct)
    return groups, techs, M, A, MS, MC


def sparse(mat):
    m, n = mat.shape
    pr = [np.flatnonzero(mat[u] > 0).astype(np.int32) for u in range(m)]
    pw = [np.ones(len(p)) for p in pr]
    pc_l = [[] for _ in range(n)]
    for u, p in enumerate(pr):
        for i in p:
            pc_l[i].append(u)
    pc = [np.array(c, dtype=np.int32) for c in pc_l]
    pwc = [np.ones(len(c)) for c in pc]
    return pr, pw, pc, pwc


def split_rows(M, rng, frac=0.2):
    """Per row with >= 2 links: hold out round(frac*n) (>= 1) links. Returns train matrix and held-out dict."""
    tr = M.copy()
    held = {}
    for gi in range(M.shape[0]):
        pos = np.flatnonzero(M[gi] > 0)
        if len(pos) < 2:
            continue
        pos = rng.permutation(pos)
        n_te = max(1, int(round(frac * len(pos))))
        held[gi] = pos[:n_te]
        tr[gi, pos[:n_te]] = 0.0
    return tr, held


def r20(sc, known, pos):
    sv = sc.astype(np.float64).copy()
    sv[known] = -1e18
    top = np.argsort(-sv, kind="mergesort")[:20]
    return len(set(top.tolist()) & set(pos.tolist())) / len(pos)


def score_all(Mtr, A, MS, MC, wals_g_cfg, wals_j_cfg, bpr_cfg, lam):
    nG, nT = Mtr.shape
    out = {}
    out["TopTech"] = np.broadcast_to(Mtr.sum(axis=0), (nG, nT))
    out["RecExp2y"] = np.broadcast_to((Mtr * np.exp(-A / 2.0)).sum(axis=0), (nG, nT))
    MJ = np.vstack([Mtr, MS, MC])
    Mj_n = MJ / np.maximum(np.linalg.norm(MJ, axis=0, keepdims=True), 1e-9)
    sim = Mj_n.T @ Mj_n
    np.fill_diagonal(sim, 0.0)
    out["CosJ_rec"] = (Mtr * np.exp(-A / 2.5)) @ sim
    if wals_g_cfg is not None:
        k, a, r = wals_g_cfg
        U, V = H.fit_wals_weighted(*sparse(Mtr), nG, nT, k, a, r, iters=10, seed=42)
        out["WALS_G"] = U @ V.T
    if wals_j_cfg is not None:
        k, a, r = wals_j_cfg
        U, V = H.fit_wals_weighted(*sparse(MJ), MJ.shape[0], nT, k, a, r, iters=10, seed=42)
        out["WALS_J"] = U[:nG] @ V.T
    if bpr_cfg is not None:
        k, r = bpr_cfg
        U, V = H.fit_bpr_fast(sparse(Mtr)[0], nG, nT, k=k, lr=0.05, reg=r, epochs=15, seed=42)
        out["BPR_G"] = U @ V.T
    if lam is not None:
        known = Mtr > 0
        rr = np.vstack([H.avg_rank_pct(out["RecExp2y"][g], known[g]) for g in range(nG)])
        rc = np.vstack([H.avg_rank_pct(out["CosJ_rec"][g], known[g]) for g in range(nG)])
        out["Blend"] = (1 - lam) * rr + lam * rc
    return out


def mean_r20(sc, Mtr, held):
    known = Mtr > 0
    return float(np.mean([r20(sc[g], known[g], pos) for g, pos in held.items()]))


def job(args):
    ver, par_only, seed = args
    snap = H.load_stix(ver)
    groups, techs, M, A, MS, MC = build(snap, par_only)
    nG, nT = M.shape
    rng = np.random.default_rng(seed)
    Mtr, held = split_rows(M, rng)
    Min, val = split_rows(Mtr, np.random.default_rng(1000 + seed))  # inner validation split

    # Choose configurations on validation (models fitted on inner-training links only)
    MJin = np.vstack([Min, MS, MC])
    best = {}
    for name, mat in (("WALS_G", Min), ("WALS_J", MJin)):
        bs, bc = -1.0, None
        sp = sparse(mat)
        for cfg in H.WALS_GRID:
            U, V = H.fit_wals_weighted(*sp, mat.shape[0], nT, *cfg, iters=10, seed=42)
            s = mean_r20((U[:nG] @ V.T), Min, val)
            if s > bs:
                bs, bc = s, cfg
        best[name] = bc
    bs, bc = -1.0, None
    for cfg in H.BPR_GRID:
        U, V = H.fit_bpr_fast(sparse(Min)[0], nG, nT, k=cfg[0], lr=0.05, reg=cfg[1], epochs=15, seed=42)
        s = mean_r20(U @ V.T, Min, val)
        if s > bs:
            bs, bc = s, cfg
    best["BPR_G"] = bc
    base_in = score_all(Min, A, MS, MC, None, None, None, None)
    known_in = Min > 0
    rr = np.vstack([H.avg_rank_pct(base_in["RecExp2y"][g], known_in[g]) for g in range(nG)])
    rc = np.vstack([H.avg_rank_pct(base_in["CosJ_rec"][g], known_in[g]) for g in range(nG)])
    bs, bl = -1.0, None
    for lam in H.LAMBDA_GRID:
        s = mean_r20((1 - lam) * rr + lam * rc, Min, val)
        if s > bs:
            bs, bl = s, lam
    best["lambda"] = bl

    # Refit on all training links, score held-out links
    sc = score_all(Mtr, A, MS, MC, best["WALS_G"], best["WALS_J"], best["BPR_G"], best["lambda"])
    known = Mtr > 0
    rows = []
    for gi, pos in held.items():
        rec = {"snapshot": ver, "level": "parent" if par_only else "subtech", "seed": seed,
               "g": groups[gi], "n_links": int(M[gi].sum()), "npos": int(len(pos))}
        for m, s in sc.items():
            rec[m] = r20(s[gi], known[gi], pos)
        rows.append(rec)
    return {"snapshot": ver, "par_only": par_only, "seed": seed, "chosen": {k: (list(v) if isinstance(v, tuple) else v) for k, v in best.items()}, "rows": rows}


def main():
    H.log_run("start", arm="A")
    t0 = time.time()
    jobs = [(v, p, s) for v in SNAPSHOTS for p in (True, False) for s in SEEDS]
    with ProcessPoolExecutor(max_workers=8) as ex:
        res = list(ex.map(job, jobs))
    out = H.OUT_DIR / "random_split.json"
    out.write_text(json.dumps(res))
    for r in res:
        df = np.mean([x["WALS_J"] - x["TopTech"] for x in r["rows"]])
        print(f"{r['snapshot']} {'parent' if r['par_only'] else 'subtech'} seed={r['seed']} chosen={r['chosen']} "
              f"WALS_J-TopTech(all groups)={df:+.3f}", flush=True)
    print(f"Saved {out} in {time.time() - t0:.0f}s")
    H.log_run("end", arm="A", outputs=["forecast/results/random_split.json"])


if __name__ == "__main__":
    main()
