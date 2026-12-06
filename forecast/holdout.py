#!/usr/bin/env python3
"""
Time-ordered ATT&CK release holdout (v10.1 -> v20.0, 10 transitions).

Ported from the exploratory pre-freeze pilot. Model fitting, tuning and scoring
are unchanged; this version reads data from data/raw/, writes to
forecast/results/, adds a group-level Wilcoxon test, and runs arms B and C of
forecast/FREEZE.md. Zero LLM calls.
"""
import json, math, time, pathlib, os, sys, subprocess
from datetime import datetime, timezone
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
import numpy as np

try:
    from scipy.stats import wilcoxon
    HAS_SCIPY = True
except Exception:
    HAS_SCIPY = False

T0 = time.time()

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
OLD_STIX = ROOT / "data/raw/attack-stix"
NEW_STIX = OLD_STIX
TIE_PRE_DIR = ROOT / "data/raw/tie-42542d30"
OUT_DIR = ROOT / "forecast/results"
OUT_DIR.mkdir(parents=True, exist_ok=True)

# Verified official release dates from MITRE attack-stix-data index.json
RELEASES = [
    ("10.1", "2021-11-10"),
    ("11.3", "2022-07-07"),
    ("12.1", "2022-11-08"),
    ("13.1", "2023-05-09"),
    ("14.1", "2023-11-14"),
    ("15.1", "2024-05-02"),
    ("16.1", "2024-11-12"),
    ("17.1", "2025-05-06"),
    ("18.1", "2025-11-13"),
    ("19.2", "2026-08-05"),
    ("20.0", "2026-10-13"),
]

# Full 64-config WALS grid (CRITICAL 3 Fix A)
WALS_K = [4, 8, 16, 32]
WALS_A = [0.5, 1.0, 5.0, 10.0]
WALS_R = [0.01, 0.1, 1.0, 10.0]
WALS_GRID = [(k, a, r) for k in WALS_K for a in WALS_A for r in WALS_R]

BPR_GRID = [(k, r) for k in [8, 16, 32] for r in [0.001, 0.01, 0.1]]

LAMBDA_GRID = [round(0.1 * i, 1) for i in range(11)]  # 0.0 .. 1.0
M_GRID = [0.0, 2.0, 5.0, 10.0, 15.0, 20.0, 30.0, 40.0, 60.0, 100.0, 1000.0]


def parse_dt(s):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(s)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)


def load_stix(ver):
    p = OLD_STIX / f"enterprise-attack-{ver}.json"
    if not p.exists():
        p = NEW_STIX / f"enterprise-attack-{ver}.json"
    d = json.loads(p.read_text())
    groups, techs, softs, camps = {}, {}, {}, {}
    for o in d["objects"]:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        eid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        if not eid:
            continue
        t = o.get("type")
        if t == "intrusion-set":
            groups[o["id"]] = eid
        elif t == "attack-pattern":
            techs[o["id"]] = eid
        elif t in ("malware", "tool"):
            softs[o["id"]] = eid
        elif t == "campaign":
            camps[o["id"]] = eid

    gt, st, ct = {}, {}, {}
    for o in d["objects"]:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        src, dst, c = o.get("source_ref"), o.get("target_ref"), o.get("created", "")
        if src in groups and dst in techs:
            k = (groups[src], techs[dst])
            if k not in gt or c < gt[k]:
                gt[k] = c
        elif src in softs and dst in techs:
            k = (softs[src], techs[dst])
            if k not in st or c < st[k]:
                st[k] = c
        elif src in camps and dst in techs:
            k = (camps[src], techs[dst])
            if k not in ct or c < ct[k]:
                ct[k] = c

    return {
        "ver": ver,
        "date": parse_dt(dict(RELEASES)[ver]),
        "techs": sorted(set(techs.values())),
        "gt": gt, "st": st, "ct": ct,
    }


def fit_wals_weighted(pos_rows, pos_w_rows, pos_cols, pos_w_cols, m, n, k, alpha, reg, iters=10, seed=42):
    """Exact Hu-Koren-Volinsky WALS with per-edge confidence weights c_ui = 1 + alpha * w_ui."""
    rng = np.random.default_rng(seed)
    U = rng.normal(0, 0.1, size=(m, k))
    V = rng.normal(0, 0.1, size=(n, k))
    eye = reg * np.eye(k)
    for _ in range(iters):
        VtV = V.T @ V + eye
        for u in range(m):
            idx = pos_rows[u]
            if len(idx) == 0:
                U[u] = 0.0
                continue
            Vi = V[idx]
            wi = alpha * pos_w_rows[u]
            U[u] = np.linalg.solve(VtV + (Vi.T * wi) @ Vi, ((1.0 + wi)[:, None] * Vi).sum(axis=0))
        UtU = U.T @ U + eye
        for i in range(n):
            idx = pos_cols[i]
            if len(idx) == 0:
                V[i] = 0.0
                continue
            Ui = U[idx]
            wi = alpha * pos_w_cols[i]
            V[i] = np.linalg.solve(UtU + (Ui.T * wi) @ Ui, ((1.0 + wi)[:, None] * Ui).sum(axis=0))
    return U, V


def fit_bpr_fast(pos_rows, m, n, k=16, lr=0.05, reg=0.01, epochs=15, seed=42):
    rng = np.random.default_rng(seed)
    U = rng.normal(0, 0.1, size=(m, k))
    V = rng.normal(0, 0.1, size=(n, k))
    pos_sets = [set(p.tolist()) for p in pos_rows]
    active_u = [u for u in range(m) if len(pos_rows[u]) > 0]
    n_samples = sum(len(p) for p in pos_rows)
    for _ in range(epochs):
        us = rng.choice(active_u, size=n_samples)
        for u in us:
            p = pos_rows[u]
            i = int(p[rng.integers(0, len(p))])
            j = int(rng.integers(0, n))
            while j in pos_sets[u]:
                j = int(rng.integers(0, n))
            x = float(U[u] @ (V[i] - V[j]))
            sig = 1.0 / (1.0 + math.exp(min(20.0, max(-20.0, x))))
            u_old = U[u].copy()
            U[u] += lr * (sig * (V[i] - V[j]) - reg * U[u])
            V[i] += lr * (sig * u_old - reg * V[i])
            V[j] += lr * (-sig * u_old - reg * V[j])
    return U, V


def fold_in_wals(V, known_idx, alpha=1.0, reg=1.0, mitre_exact=False):
    if len(known_idx) == 0:
        return np.zeros(V.shape[0], dtype=np.float64)
    k = V.shape[1]
    VtV = V.T @ V + reg * np.eye(k)
    Vk = V[known_idx]
    if mitre_exact:
        u = np.linalg.solve(VtV + (Vk.T @ Vk), Vk.sum(axis=0))
    else:
        u = np.linalg.solve(VtV + alpha * (Vk.T @ Vk), (1.0 + alpha) * Vk.sum(axis=0))
    return u @ V.T


def fold_in_bpr(V, known_idx, lr=0.05, reg=0.01, steps=300, seed=42):
    if len(known_idx) == 0:
        return np.zeros(V.shape[0], dtype=np.float64)
    rng = np.random.default_rng(seed)
    n, k = V.shape
    u = rng.normal(0, 0.1, size=k)
    kset = set(known_idx)
    karr = np.array(known_idx)
    for _ in range(steps):
        i = int(karr[rng.integers(0, len(karr))])
        j = int(rng.integers(0, n))
        while j in kset:
            j = int(rng.integers(0, n))
        x = float(u @ (V[i] - V[j]))
        sig = 1.0 / (1.0 + math.exp(min(20.0, max(-20.0, x))))
        u += lr * (sig * (V[i] - V[j]) - reg * u)
    return u @ V.T


def avg_rank_pct(vec, known_mask):
    """Tie-safe average rank percentile over unseen items in [0, 1]."""
    out = np.zeros_like(vec, dtype=np.float64)
    u = np.flatnonzero(~known_mask)
    nu = len(u)
    if nu == 0:
        return out
    sc = vec[u]
    order = np.argsort(sc, kind="mergesort")
    sorted_sc = sc[order]
    ranks = np.empty(nu, dtype=np.float64)
    i = 0
    while i < nu:
        j = i + 1
        while j < nu and sorted_sc[j] == sorted_sc[i]:
            j += 1
        avg_r = 0.5 * (i + j - 1)
        ranks[order[i:j]] = avg_r / max(1, nu - 1)
        i = j
    out[u] = ranks
    return out


def minmax_norm(vec, known_mask):
    out = np.zeros_like(vec, dtype=np.float64)
    u = np.flatnonzero(~known_mask)
    if len(u) == 0:
        return out
    sc = vec[u]
    lo, hi = sc.min(), sc.max()
    out[u] = (sc - lo) / (hi - lo) if hi > lo else 0.5
    return out


def zscore_norm(vec, known_mask):
    out = np.zeros_like(vec, dtype=np.float64)
    u = np.flatnonzero(~known_mask)
    if len(u) == 0:
        return out
    sc = vec[u]
    sd = sc.std()
    out[u] = (sc - sc.mean()) / sd if sd > 1e-12 else 0.0
    return out


def eval_ranking(score_vec, known_mask, pos_idx):
    sv = score_vec.copy()
    sv[known_mask] = -1e18
    order = np.argsort(-sv, kind="mergesort")
    pset = set(pos_idx)
    h10 = sum(1 for x in order[:10] if x in pset)
    h20 = sum(1 for x in order[:20] if x in pset)
    h50 = sum(1 for x in order[:50] if x in pset)
    npos = len(pset)
    dcg = sum(1.0 / math.log2(r + 2) for r, x in enumerate(order[:20]) if x in pset)
    idcg = sum(1.0 / math.log2(r + 2) for r in range(min(20, npos)))
    ndcg20 = dcg / idcg if idcg > 0 else 0.0
    rk_of = {int(idx): r + 1 for r, idx in enumerate(order)}
    pr = sorted(rk_of[int(idx)] for idx in pos_idx)
    return h10 / npos, h20 / npos, h50 / npos, ndcg20, h20, npos, pr


def _worker_fit_snapshot(args):
    """Fit all WALS & BPR grids for ONE snapshot (t, par_only) in a worker process."""
    t_idx, par_only, M, A, MS, AS, MC, AC = args
    nG, nT = M.shape
    MJ_bin = np.vstack([M, MS, MC])
    MJ_w = np.vstack([
        M * np.exp(-A / 2.5),
        MS * np.exp(-AS / 2.5),
        MC * np.exp(-AC / 2.5),
    ])

    def build_sparse(mat_bin, mat_w):
        m, n = mat_bin.shape
        pr, pwr = [], []
        pc_l, pwc_l = [[] for _ in range(n)], [[] for _ in range(n)]
        for u in range(m):
            idx = np.flatnonzero(mat_bin[u] > 0).astype(np.int32)
            w = mat_w[u, idx].astype(np.float64)
            pr.append(idx)
            pwr.append(w)
            for ti, wv in zip(idx, w):
                pc_l[ti].append(u)
                pwc_l[ti].append(wv)
        pc = [np.array(c, dtype=np.int32) for c in pc_l]
        pwc = [np.array(c, dtype=np.float64) for c in pwc_l]
        return pr, pwr, pc, pwc

    pr_g, pwr_g, pc_g, pwc_g = build_sparse(M, M)
    pr_j, pwr_j, pc_j, pwc_j = build_sparse(MJ_bin, MJ_bin)
    pr_jr, pwr_jr, pc_jr, pwc_jr = build_sparse(MJ_bin, MJ_w)

    mJ = MJ_bin.shape[0]
    wals_g = {}
    wals_j = {}
    wals_jr = {}
    for ci, (k, a, r) in enumerate(WALS_GRID):
        Ug, Vg = fit_wals_weighted(pr_g, pwr_g, pc_g, pwc_g, nG, nT, k, a, r, iters=10, seed=42)
        wals_g[(k, a, r)] = (Ug @ Vg.T).astype(np.float32)

        Uj, Vj = fit_wals_weighted(pr_j, pwr_j, pc_j, pwc_j, mJ, nT, k, a, r, iters=10, seed=42)
        wals_j[(k, a, r)] = (Uj[:nG] @ Vj.T).astype(np.float32)

        Ujr, Vjr = fit_wals_weighted(pr_jr, pwr_jr, pc_jr, pwc_jr, mJ, nT, k, a, r, iters=10, seed=42)
        wals_jr[(k, a, r)] = (Ujr[:nG] @ Vjr.T).astype(np.float32)

    bpr_g = {}
    bpr_j = {}
    for k, r in BPR_GRID:
        Ug, Vg = fit_bpr_fast(pr_g, nG, nT, k=k, lr=0.05, reg=r, epochs=15, seed=42)
        bpr_g[(k, r)] = (Ug @ Vg.T).astype(np.float32)
        Uj, Vj = fit_bpr_fast(pr_j, mJ, nT, k=k, lr=0.05, reg=r, epochs=15, seed=42)
        bpr_j[(k, r)] = (Uj[:nG] @ Vj.T).astype(np.float32)

    return t_idx, par_only, wals_g, wals_j, wals_jr, bpr_g, bpr_j


def paired_stats(vals_a, vals_b, groups_list, releases_list, seed=7):
    """Compute diff, episode-bootstrap 95% CI, group-clustered 95% CI, release-clustered 95% CI, and Wilcoxon p."""
    a = np.asarray(vals_a, dtype=np.float64)
    b = np.asarray(vals_b, dtype=np.float64)
    d = a - b
    n = len(d)
    mean_d = float(d.mean())
    rng = np.random.default_rng(seed)
    B = 2000
    # 1. Episode bootstrap
    bi = rng.integers(0, n, size=(B, n))
    ep_ci = np.quantile(d[bi].mean(axis=1), [0.025, 0.975]).tolist()

    # 2. Group-clustered bootstrap
    g_to_idx = defaultdict(list)
    for i, g in enumerate(groups_list):
        g_to_idx[g].append(i)
    ug = sorted(g_to_idx.keys())
    g_sums = np.array([d[g_to_idx[g]].sum() for g in ug])
    g_cnts = np.array([len(g_to_idx[g]) for g in ug])
    g_bi = rng.integers(0, len(ug), size=(B, len(ug)))
    g_means = g_sums[g_bi].sum(axis=1) / g_cnts[g_bi].sum(axis=1)
    grp_ci = np.quantile(g_means, [0.025, 0.975]).tolist()

    # 3. Release-clustered bootstrap
    r_to_idx = defaultdict(list)
    for i, rv in enumerate(releases_list):
        r_to_idx[rv].append(i)
    ur = sorted(r_to_idx.keys())
    r_sums = np.array([d[r_to_idx[rv]].sum() for rv in ur])
    r_cnts = np.array([len(r_to_idx[rv]) for rv in ur])
    r_bi = rng.integers(0, len(ur), size=(B, len(ur)))
    r_means = r_sums[r_bi].sum(axis=1) / r_cnts[r_bi].sum(axis=1)
    rel_ci = np.quantile(r_means, [0.025, 0.975]).tolist()

    # 4. Paired Wilcoxon signed-rank p-value (two-sided)
    wp = float("nan")
    if HAS_SCIPY and np.any(np.abs(d) > 1e-12):
        try:
            wp = float(wilcoxon(d, zero_method="wilcox", alternative="two-sided").pvalue)
        except Exception:
            wp = float("nan")

    # 5. Wilcoxon signed-rank on per-group mean differences (primary test: groups are the unit)
    wp_g = float("nan")
    g_mean_d = g_sums / g_cnts
    if HAS_SCIPY and np.any(np.abs(g_mean_d) > 1e-12):
        try:
            wp_g = float(wilcoxon(g_mean_d, zero_method="wilcox", alternative="two-sided").pvalue)
        except Exception:
            wp_g = float("nan")

    return {
        "diff": mean_d,
        "wilcoxon_grp_p": wp_g,
        "n_episodes": int(n),
        "n_groups": int(len(ug)),
        "ep_ci": ep_ci,
        "grp_ci": grp_ci,
        "rel_ci": rel_ci,
        "wilcoxon_p": wp,
    }


def log_run(event, **kw):
    try:
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    except Exception:
        head = None
    rec = {"ts": datetime.now(timezone.utc).isoformat(), "script": "forecast/" + pathlib.Path(sys.argv[0]).name, "event": event, "git_head": head, **kw}
    with open(OUT_DIR / "run_log.jsonl", "a") as f:
        f.write(json.dumps(rec) + "\n")


def main():
    log_run("start")
    from arms_bc import arm_b, arm_c
    arms_out = {}
    print("Loading 11 STIX snapshots (v10.1 -> v20.0)...", flush=True)
    snaps = {v: load_stix(v) for v, _ in RELEASES}

    # Fit true pre-cutoff MITRE TIE (commit 42542d30f4, 6,236 reports)
    print("Fitting pre-cutoff MITRE TIE-6236 (commit 42542d30f4)...", flush=True)
    npz = np.load(TIE_PRE_DIR / "app.trained.model.zip", allow_pickle=False)
    V_off = npz["V"].astype(np.float64)
    off_tids = [str(x) for x in npz["technique_ids"]]
    off_t2i = {t: i for i, t in enumerate(off_tids)}
    off_reg = float(npz["hyperparameters"]["regularization_coefficient"][0])

    tie_models = {}
    for par_only, fn, cfg in [
        (True, "combined_dataset_parent_only.json", (4, 1.0, 0.01)),
        (False, "combined_dataset_full_frequency.json", (16, 5.0, 1.0)),
    ]:
        reps = json.loads((TIE_PRE_DIR / fn).read_text())["reports"]
        tids = sorted({t for r in reps for t in r.get("mitre_techniques", {})})
        t2i = {t: i for i, t in enumerate(tids)}
        m_r, n_t = len(reps), len(tids)
        pr, pwr = [], []
        pc_l, pwc_l = [[] for _ in range(n_t)], [[] for _ in range(n_t)]
        for ri, r in enumerate(reps):
            idxs = np.array(sorted({t2i[t] for t in r.get("mitre_techniques", {}) if t in t2i}), dtype=np.int32)
            pr.append(idxs)
            pwr.append(np.ones(len(idxs), dtype=np.float64))
            for ti in idxs:
                pc_l[ti].append(ri)
                pwc_l[ti].append(1.0)
        pc = [np.array(c, dtype=np.int32) for c in pc_l]
        pwc = [np.array(c, dtype=np.float64) for c in pwc_l]
        pop = np.array([len(c) for c in pc], dtype=np.float64)
        _, V_w = fit_wals_weighted(pr, pwr, pc, pwc, m_r, n_t, cfg[0], cfg[1], cfg[2], iters=10, seed=42)
        _, V_b = fit_bpr_fast(pr, m_r, n_t, k=16, lr=0.05, reg=0.01, epochs=12, seed=42)
        tie_models[par_only] = {"tids": tids, "t2i": t2i, "pop": pop, "V_wmf": V_w, "V_bpr": V_b, "cfg": cfg}

    print(f"Pre-cutoff TIE fitted in {time.time()-T0:.1f}s. Building snapshot matrices for v10.1..v19.2...", flush=True)

    # Build transitions and per-snapshot matrices for both modes
    mode_data = {}
    worker_jobs = []
    for par_only in [True, False]:
        trans = []
        snap_mats = []
        for t_idx in range(len(RELEASES) - 1):
            v0, _ = RELEASES[t_idx]
            v1, _ = RELEASES[t_idx + 1]
            def proj(d):
                if not par_only:
                    return d
                p = {}
                for (e, t), c in d.items():
                    pt = t.split(".")[0]
                    if (e, pt) not in p or c < p[(e, pt)]:
                        p[(e, pt)] = c
                return p

            e0, e1 = proj(snaps[v0]["gt"]), proj(snaps[v1]["gt"])
            st0 = proj(snaps[v0]["st"])
            ct0 = proj(snaps[v0]["ct"])
            s0 = snaps[v0]
            dt0 = s0["date"]
            techs = sorted(set(t.split(".")[0] if par_only else t for t in s0["techs"]))
            tset0 = set(techs)
            ag0 = {g for (g, _) in e0}

            clean, unfilt = defaultdict(list), defaultdict(list)
            for (g, t), cstr in e1.items():
                if (g, t) not in e0 and g in ag0 and t in tset0:
                    unfilt[g].append(t)
                    cdt = parse_dt(cstr)
                    if cdt is None or cdt >= dt0:
                        clean[g].append(t)
            trans.append((v0, v1, e0, clean, unfilt))

            groups = sorted(ag0)
            softs = sorted({s for (s, _) in st0})
            camps = sorted({c for (c, _) in ct0})
            g2i = {g: i for i, g in enumerate(groups)}
            s2i = {s: i for i, s in enumerate(softs)}
            c2i = {c: i for i, c in enumerate(camps)}
            t2i = {t: i for i, t in enumerate(techs)}
            nG, nS, nC, nT = len(groups), len(softs), len(camps), len(techs)

            def fill_mat(ed, row_map, nR):
                mat = np.zeros((nR, nT), dtype=np.float64)
                age = np.zeros((nR, nT), dtype=np.float64)
                for (e, t), cstr in ed.items():
                    if t in t2i:
                        ri, ti = row_map[e], t2i[t]
                        mat[ri, ti] = 1.0
                        cdt = parse_dt(cstr)
                        age[ri, ti] = max(0.0, (dt0 - cdt).total_seconds() / (365.25 * 86400)) if cdt else 3.0
                return mat, age

            M, A = fill_mat(e0, g2i, nG)
            MS, AS = fill_mat(st0, s2i, nS)
            MC, AC = fill_mat(ct0, c2i, nC)

            snap_mats.append({
                "v0": v0, "v1": v1, "groups": groups, "techs": techs,
                "g2i": g2i, "t2i": t2i, "M": M, "A": A, "MS": MS, "AS": AS, "MC": MC, "AC": AC,
            })
            worker_jobs.append((t_idx, par_only, M, A, MS, AS, MC, AC))
        mode_data[par_only] = {"trans": trans, "snaps": snap_mats}

    print(f"Running 64-config WALS (G, Joint, Joint-Rec) + 9-config BPR (G, Joint) across 20 snapshot-modes on 8 cores...", flush=True)
    t_pool = time.time()
    fitted = {}
    with ProcessPoolExecutor(max_workers=8) as ex:
        for res in ex.map(_worker_fit_snapshot, worker_jobs):
            t_idx, par_only, wg, wj, wjr, bg, bj = res
            fitted[(par_only, t_idx)] = (wg, wj, wjr, bg, bj)
    print(f"All WALS/BPR grids finished in {time.time()-t_pool:.1f}s!", flush=True)

    # Save structured output for Part 2 (CISA + Conformal + Dropout)
    export_json = {"releases": RELEASES, "modes": {}}

    for par_only, mlbl in [(True, "PARENT-ONLY (T1xxx)"), (False, "FULL SUB-TECHNIQUES")]:
        print("\n" + "=" * 115)
        print(f"MODE: {mlbl}  (v10.1 -> v20.0 | warm-up t=0..3 | primary test t=4..9 | post-TIE t=6..9)")
        print("=" * 115, flush=True)

        trans = mode_data[par_only]["trans"]
        snaps_m = mode_data[par_only]["snaps"]
        tm = tie_models[par_only]
        k_b, a_b, r_b = tm["cfg"]

        # Precompute all base score matrices & normalizations per snapshot t=0..9
        scored = []
        for t_idx in range(len(trans)):
            sm = snaps_m[t_idx]
            M, A, MS, AS, MC, AC = sm["M"], sm["A"], sm["MS"], sm["AS"], sm["MC"], sm["AC"]
            nG, nT = M.shape
            known = M > 0
            n_known = M.sum(axis=1)
            n_eff = (M * np.exp(-A / 2.5)).sum(axis=1)

            top_sc = np.broadcast_to(M.sum(axis=0), (nG, nT)).copy()
            rec1_sc = np.broadcast_to((M * np.exp(-A / 1.0)).sum(axis=0), (nG, nT)).copy()
            rec2_sc = np.broadcast_to((M * np.exp(-A / 2.0)).sum(axis=0), (nG, nT)).copy()
            rec3_sc = np.broadcast_to((M * np.exp(-A / 3.0)).sum(axis=0), (nG, nT)).copy()
            rec_win2_sc = np.broadcast_to((M * (A <= 2.0)).sum(axis=0), (nG, nT)).copy()
            # Joint recency (G+S+C)
            MJ_rec_sum = (M * np.exp(-A / 2.0)).sum(axis=0) + (MS * np.exp(-AS / 2.0)).sum(axis=0) + (MC * np.exp(-AC / 2.0)).sum(axis=0)
            rec2_joint_sc = np.broadcast_to(MJ_rec_sum, (nG, nT)).copy()

            # Cosine CF ablations (binary vs recency-weighted, G-only vs Joint G+S+C)
            Mg_n = M / np.maximum(np.linalg.norm(M, axis=0, keepdims=True), 1e-9)
            sim_g = Mg_n.T @ Mg_n
            np.fill_diagonal(sim_g, 0.0)
            cos_g_bin = M @ sim_g
            cos_g_rec = (M * np.exp(-A / 2.5)) @ sim_g

            MJ = np.vstack([M, MS, MC])
            Mj_n = MJ / np.maximum(np.linalg.norm(MJ, axis=0, keepdims=True), 1e-9)
            sim_j = Mj_n.T @ Mj_n
            np.fill_diagonal(sim_j, 0.0)
            cos_j_bin = M @ sim_j
            cos_j_rec = (M * np.exp(-A / 2.5)) @ sim_j

            wg, wj, wjr, bg, bj = fitted[(par_only, t_idx)]

            # Pre-cutoff TIE-6236 scores (ONLY scored on t >= 6 in reporting! Computed for t >= 6 only to guarantee zero pre-cutoff use!)
            tie_top_sc = np.full((nG, nT), -1e6)
            tie_wmf_sc = np.full((nG, nT), -1e6)
            tie_bpr_sc = np.full((nG, nT), -1e6)
            tie_off_sc = np.full((nG, nT), -1e6)
            if t_idx >= 6:
                s2t = {ti: tm["t2i"][t] for t, ti in sm["t2i"].items() if t in tm["t2i"]}
                s2o = {ti: off_t2i[t] for t, ti in sm["t2i"].items() if t in off_t2i} if not par_only else {}
                for gi in range(nG):
                    k_stix = np.flatnonzero(known[gi])
                    k_tie = [s2t[ti] for ti in k_stix if ti in s2t]
                    sc_w = fold_in_wals(tm["V_wmf"], k_tie, alpha=a_b, reg=r_b, mitre_exact=False)
                    sc_b = fold_in_bpr(tm["V_bpr"], k_tie, lr=0.05, reg=0.01, steps=300, seed=42 + gi)
                    for ti, tti in s2t.items():
                        tie_top_sc[gi, ti] = tm["pop"][tti]
                        tie_wmf_sc[gi, ti] = sc_w[tti]
                        tie_bpr_sc[gi, ti] = sc_b[tti]
                    if not par_only:
                        k_off = [s2o[ti] for ti in k_stix if ti in s2o]
                        sc_o = fold_in_wals(V_off, k_off, alpha=1.0, reg=max(off_reg, 1e-6), mitre_exact=True)
                        for ti, oti in s2o.items():
                            tie_off_sc[gi, ti] = sc_o[oti]

            def norm_mat(mat, fn):
                return np.vstack([fn(mat[gi], known[gi]) for gi in range(nG)])

            scored.append({
                "v0": sm["v0"], "v1": sm["v1"],
                "g2i": sm["g2i"], "t2i": sm["t2i"],
                "known": known, "n_known": n_known, "n_eff": n_eff,
                "TopTech": top_sc,
                "RecExp1y": rec1_sc, "RecExp2y": rec2_sc, "RecExp3y": rec3_sc,
                "RecWin2y": rec_win2_sc, "RecJoint2y": rec2_joint_sc,
                "CosG_bin": cos_g_bin, "CosG_rec": cos_g_rec,
                "CosJ_bin": cos_j_bin, "CosJ_rec": cos_j_rec,
                "wals_g": wg, "wals_j": wj, "wals_jr": wjr,
                "bpr_g": bg, "bpr_j": bj,
                "TIE_Top": tie_top_sc, "TIE_WMF": tie_wmf_sc, "TIE_BPR": tie_bpr_sc, "TIE_Off": tie_off_sc,
                # Precomputed rank-percentile normalizations (tie-safe average rank!)
                "r_rec2": norm_mat(rec2_sc, avg_rank_pct),
                "r_cosj_rec": norm_mat(cos_j_rec, avg_rank_pct),
                "r_cosj_bin": norm_mat(cos_j_bin, avg_rank_pct),
                "r_tie_wmf": norm_mat(tie_wmf_sc, avg_rank_pct) if t_idx >= 6 else None,
                # Minmax & Z-score normalizations for MAJOR 5a check
                "mm_rec2": norm_mat(rec2_sc, minmax_norm),
                "mm_cosj_rec": norm_mat(cos_j_rec, minmax_norm),
                "zs_rec2": norm_mat(rec2_sc, zscore_norm),
                "zs_cosj_rec": norm_mat(cos_j_rec, zscore_norm),
            })

        def eval_t(t_idx, sc_mat, use_unfilt=False):
            v0, v1, e0, clean, unfilt = trans[t_idx]
            target = unfilt if use_unfilt else clean
            sd = scored[t_idx]
            g2i, t2i, known, n_known = sd["g2i"], sd["t2i"], sd["known"], sd["n_known"]
            rows = []
            for g, pos in sorted(target.items()):
                if g not in g2i:
                    continue
                gi = g2i[g]
                pidx = [t2i[t] for t in pos if t in t2i and not known[gi, t2i[t]]]
                if not pidx:
                    continue
                r10, r20, r50, ndcg, h20, npos, pr = eval_ranking(sc_mat[gi], known[gi], pidx)
                rows.append({
                    "t": t_idx, "rel": f"{v0}->{v1}", "g": g,
                    "nk": int(n_known[gi]), "ne": float(sd["n_eff"][gi]),
                    "nu": int((~known[gi]).sum()),
                    "r10": r10, "r20": r20, "r50": r50, "ndcg": ndcg,
                    "h20": h20, "npos": npos, "pr": pr,
                })
            return rows

        # -----------------------------------------------------------------
        # STRICT PRIOR-FOLD TUNING (< t) FOR WALS, BPR, FIXED-LAMBDA, EB-SHRINK
        # -----------------------------------------------------------------
        # First precompute per-t episode R@20 for every WALS/BPR grid config to make tuning instant
        def cache_grid_r20(key, grid):
            out = {}
            for cfg in grid:
                out[cfg] = [[r["r20"] for r in eval_t(t, scored[t][key][cfg])] for t in range(len(trans))]
            return out

        wg_r20 = cache_grid_r20("wals_g", WALS_GRID)
        wj_r20 = cache_grid_r20("wals_j", WALS_GRID)
        wjr_r20 = cache_grid_r20("wals_jr", WALS_GRID)
        bg_r20 = cache_grid_r20("bpr_g", BPR_GRID)
        bj_r20 = cache_grid_r20("bpr_j", BPR_GRID)

        def select_best_grid(r20_cache, grid, t, default_cfg):
            if t == 0:
                return default_cfg
            best_c, best_s = None, -1.0
            for cfg in grid:
                vals = [v for p in range(t) for v in r20_cache[cfg][p]]
                s = float(np.mean(vals))
                if s > best_s:
                    best_s, best_c = s, cfg
            return best_c

        chosen_wg = [select_best_grid(wg_r20, WALS_GRID, t, (8, 1.0, 1.0)) for t in range(len(trans))]
        chosen_wj = [select_best_grid(wj_r20, WALS_GRID, t, (8, 1.0, 1.0)) for t in range(len(trans))]
        chosen_wjr = [select_best_grid(wjr_r20, WALS_GRID, t, (8, 1.0, 1.0)) for t in range(len(trans))]
        chosen_bg = [select_best_grid(bg_r20, BPR_GRID, t, (16, 0.01)) for t in range(len(trans))]
        chosen_bj = [select_best_grid(bj_r20, BPR_GRID, t, (16, 0.01)) for t in range(len(trans))]

        # Also add rank-normed matrices for prior-tuned Joint-STIX-WALS & Joint-STIX-WALS-Rec
        for t in range(len(trans)):
            sd = scored[t]
            nG = sd["known"].shape[0]
            sd["WALS_G"] = sd["wals_g"][chosen_wg[t]]
            sd["WALS_J"] = sd["wals_j"][chosen_wj[t]]
            sd["WALS_JR"] = sd["wals_jr"][chosen_wjr[t]]
            sd["BPR_G"] = sd["bpr_g"][chosen_bg[t]]
            sd["BPR_J"] = sd["bpr_j"][chosen_bj[t]]
            sd["r_wals_j"] = np.vstack([avg_rank_pct(sd["WALS_J"][gi], sd["known"][gi]) for gi in range(nG)])
            sd["r_wals_jr"] = np.vstack([avg_rank_pct(sd["WALS_JR"][gi], sd["known"][gi]) for gi in range(nG)])

        # Strictly prior-fold tune Fixed-Lambda and EB-Shrink (both n_known and n_eff) for each (prior, cf) pair!
        def tune_fusion(prior_key, cf_key, size_key="n_known"):
            # Precompute R@20 per (t, param)
            lam_r20 = {lam: [] for lam in LAMBDA_GRID}
            m_r20 = {mv: [] for mv in M_GRID}
            for t in range(len(trans)):
                sd = scored[t]
                P = sd[prior_key]
                C = sd[cf_key]
                sz = sd[size_key]
                for lam in LAMBDA_GRID:
                    sc = (1.0 - lam) * P + lam * C
                    lam_r20[lam].append([r["r20"] for r in eval_t(t, sc)])
                for mv in M_GRID:
                    wg_v = (sz / (sz + mv))[:, None] if mv > 0 else np.ones((len(sz), 1))
                    sc = (1.0 - wg_v) * P + wg_v * C
                    m_r20[mv].append([r["r20"] for r in eval_t(t, sc)])

            ch_lam, ch_m = [], []
            for t in range(len(trans)):
                if t == 0:
                    ch_lam.append(0.5)
                    ch_m.append(20.0)
                else:
                    bl, bls = None, -1.0
                    for lam in LAMBDA_GRID:
                        s = float(np.mean([v for p in range(t) for v in lam_r20[lam][p]]))
                        if s > bls:
                            bls, bl = s, lam
                    ch_lam.append(bl)

                    bm, bms = None, -1.0
                    for mv in M_GRID:
                        s = float(np.mean([v for p in range(t) for v in m_r20[mv][p]]))
                        if s > bms:
                            bms, bm = s, mv
                    ch_m.append(bm)
            return ch_lam, ch_m

        # Also tune for t=10 (i.e. using ALL v10.1..v20.0, or at any snapshot v_pre for CISA!)
        def tune_fusion_at_cutoff(prior_key, cf_key, size_key, max_t_excl):
            lam_scores = {}
            for lam in LAMBDA_GRID:
                vals = []
                for p in range(max_t_excl):
                    sd = scored[p]
                    sc = (1.0 - lam) * sd[prior_key] + lam * sd[cf_key]
                    vals.extend(r["r20"] for r in eval_t(p, sc))
                lam_scores[lam] = float(np.mean(vals))
            best_lam = max(LAMBDA_GRID, key=lambda x: lam_scores[x])

            m_scores = {}
            for mv in M_GRID:
                vals = []
                for p in range(max_t_excl):
                    sd = scored[p]
                    sz = sd[size_key]
                    wg_v = (sz / (sz + mv))[:, None] if mv > 0 else np.ones((len(sz), 1))
                    sc = (1.0 - wg_v) * sd[prior_key] + wg_v * sd[cf_key]
                    vals.extend(r["r20"] for r in eval_t(p, sc))
                m_scores[mv] = float(np.mean(vals))
            best_m = max(M_GRID, key=lambda x: m_scores[x])
            return best_lam, best_m

        fusions = {
            "CosJ_rec_nk": ("r_rec2", "r_cosj_rec", "n_known"),
            "CosJ_rec_ne": ("r_rec2", "r_cosj_rec", "n_eff"),
            "CosJ_bin_nk": ("r_rec2", "r_cosj_bin", "n_known"),
            "WALS_J_nk":   ("r_rec2", "r_wals_j",   "n_known"),
            "WALS_JR_nk":  ("r_rec2", "r_wals_jr",  "n_known"),
            "CosJ_mm_nk":  ("mm_rec2", "mm_cosj_rec", "n_known"),
            "CosJ_zs_nk":  ("zs_rec2", "zs_cosj_rec", "n_known"),
        }
        tuned_f = {k: tune_fusion(*v) for k, v in fusions.items()}

        print(f"Prior-tuned Joint-STIX-WALS(G+S+C) cfg (t=4..9): {chosen_wj[4:]}")
        print(f"Prior-tuned Joint-STIX-WALS-Rec    cfg (t=4..9): {chosen_wjr[4:]}")
        print(f"Prior-tuned STIX-WALS(G-only)      cfg (t=4..9): {chosen_wg[4:]}")
        print(f"Prior-tuned lambda (Rec+CosJ_rec, t=4..9):       {tuned_f['CosJ_rec_nk'][0][4:]}")
        print(f"Prior-tuned m_nk   (Rec+CosJ_rec, t=4..9):       {tuned_f['CosJ_rec_nk'][1][4:]}")
        print(f"Prior-tuned m_ne   (Rec+CosJ_rec, t=4..9):       {tuned_f['CosJ_rec_ne'][1][4:]}")
        print(f"Prior-tuned lambda (Rec+WALS_J,   t=4..9):       {tuned_f['WALS_J_nk'][0][4:]}")
        print(f"Prior-tuned m_nk   (Rec+WALS_J,   t=4..9):       {tuned_f['WALS_J_nk'][1][4:]}")
        print(f"Prior-tuned lambda (Rec+WALS_JR,  t=4..9):       {tuned_f['WALS_JR_nk'][0][4:]}")
        print(f"Prior-tuned m_nk   (Rec+WALS_JR,  t=4..9):       {tuned_f['WALS_JR_nk'][1][4:]}")

        # Build complete model dictionary
        def get_sc(t, name):
            sd = scored[t]
            if name in ("TopTech", "RecExp1y", "RecExp2y", "RecExp3y", "RecWin2y", "RecJoint2y",
                        "CosG_bin", "CosG_rec", "CosJ_bin", "CosJ_rec",
                        "WALS_G", "WALS_J", "WALS_JR", "BPR_G", "BPR_J",
                        "TIE_Top", "TIE_WMF", "TIE_BPR", "TIE_Off"):
                return sd[name]
            if name == "Fixed50(Rec+CosJ)":
                return 0.5 * sd["r_rec2"] + 0.5 * sd["r_cosj_rec"]
            if name == "FixedLam(Rec+CosJ)":
                lam = tuned_f["CosJ_rec_nk"][0][t]
                return (1.0 - lam) * sd["r_rec2"] + lam * sd["r_cosj_rec"]
            if name == "EB_nk(Rec+CosJ,prior-m)":
                mv = tuned_f["CosJ_rec_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_cosj_rec"]
            if name == "EB_ne(Rec+CosJ,prior-m)":
                mv = tuned_f["CosJ_rec_ne"][1][t]
                wg_v = (sd["n_eff"] / (sd["n_eff"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_eff"]), 1))
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_cosj_rec"]
            if name == "EB_nk(Rec+CosJ,m=20)":
                wg_v = (sd["n_known"] / (sd["n_known"] + 20.0))[:, None]
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_cosj_rec"]
            if name == "FixedLam(Rec+CosJ_bin)":
                lam = tuned_f["CosJ_bin_nk"][0][t]
                return (1.0 - lam) * sd["r_rec2"] + lam * sd["r_cosj_bin"]
            if name == "EB_nk(Rec+CosJ_bin,prior-m)":
                mv = tuned_f["CosJ_bin_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_cosj_bin"]
            if name == "FixedLam(Rec+WALS_J)":
                lam = tuned_f["WALS_J_nk"][0][t]
                return (1.0 - lam) * sd["r_rec2"] + lam * sd["r_wals_j"]
            if name == "EB_nk(Rec+WALS_J,prior-m)":
                mv = tuned_f["WALS_J_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_wals_j"]
            if name == "FixedLam(Rec+WALS_JR)":
                lam = tuned_f["WALS_JR_nk"][0][t]
                return (1.0 - lam) * sd["r_rec2"] + lam * sd["r_wals_jr"]
            if name == "EB_nk(Rec+WALS_JR,prior-m)":
                mv = tuned_f["WALS_JR_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_wals_jr"]
            if name == "FixedLam_MM(Rec+CosJ)":
                lam = tuned_f["CosJ_mm_nk"][0][t]
                return (1.0 - lam) * sd["mm_rec2"] + lam * sd["mm_cosj_rec"]
            if name == "EB_nk_MM(Rec+CosJ,prior-m)":
                mv = tuned_f["CosJ_mm_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["mm_rec2"] + wg_v * sd["mm_cosj_rec"]
            if name == "FixedLam_ZS(Rec+CosJ)":
                lam = tuned_f["CosJ_zs_nk"][0][t]
                return (1.0 - lam) * sd["zs_rec2"] + lam * sd["zs_cosj_rec"]
            if name == "EB_nk_ZS(Rec+CosJ,prior-m)":
                mv = tuned_f["CosJ_zs_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["zs_rec2"] + wg_v * sd["zs_cosj_rec"]
            if name == "FixedLam_STIX(Rec+TIE)":
                # Uses STIX prior-tuned lambda from CosJ (zero TIE leakage!)
                lam = tuned_f["CosJ_rec_nk"][0][t]
                return (1.0 - lam) * sd["r_rec2"] + lam * sd["r_tie_wmf"]
            if name == "EB_nk_STIX(Rec+TIE)":
                mv = tuned_f["CosJ_rec_nk"][1][t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                return (1.0 - wg_v) * sd["r_rec2"] + wg_v * sd["r_tie_wmf"]
            if name == "Fixed50(Rec+TIE)":
                return 0.5 * sd["r_rec2"] + 0.5 * sd["r_tie_wmf"]
            raise KeyError(name)

        pure_stix_models = [
            "TopTech", "RecExp1y", "RecExp2y", "RecExp3y", "RecWin2y", "RecJoint2y",
            "WALS_G", "WALS_J", "WALS_JR", "BPR_G", "BPR_J",
            "CosG_bin", "CosG_rec", "CosJ_bin", "CosJ_rec",
            "Fixed50(Rec+CosJ)", "FixedLam(Rec+CosJ)", "EB_nk(Rec+CosJ,prior-m)", "EB_ne(Rec+CosJ,prior-m)", "EB_nk(Rec+CosJ,m=20)",
            "FixedLam(Rec+CosJ_bin)", "EB_nk(Rec+CosJ_bin,prior-m)",
            "FixedLam(Rec+WALS_J)", "EB_nk(Rec+WALS_J,prior-m)",
            "FixedLam(Rec+WALS_JR)", "EB_nk(Rec+WALS_JR,prior-m)",
            "FixedLam_MM(Rec+CosJ)", "EB_nk_MM(Rec+CosJ,prior-m)",
            "FixedLam_ZS(Rec+CosJ)", "EB_nk_ZS(Rec+CosJ,prior-m)",
        ]
        post_tie_extra = ["TIE_Top", "TIE_WMF", "TIE_BPR", "Fixed50(Rec+TIE)", "FixedLam_STIX(Rec+TIE)", "EB_nk_STIX(Rec+TIE)"]
        if not par_only:
            post_tie_extra.insert(1, "TIE_Off")

        # Evaluate ALL pure STIX models across t=0..9 (clean) and t=4..9 (unfiltered sensitivity)
        rows_clean = {m: [eval_t(t, get_sc(t, m), use_unfilt=False) for t in range(len(trans))] for m in pure_stix_models}
        rows_unfilt = {m: [eval_t(t, get_sc(t, m), use_unfilt=True) for t in range(4, len(trans))] for m in pure_stix_models}
        for m in post_tie_extra:
            rows_clean[m] = [eval_t(t, get_sc(t, m), use_unfilt=False) if t >= 6 else [] for t in range(len(trans))]

        # Print Table 1: Primary Test Window t=4..9 (v14.1 -> v20.0, warm-up v10.1 -> v14.1)
        def print_window(win_lbl, t_range, m_list, show_tie_ref=False):
            print(f"\n--- {win_lbl} [{mlbl}] ---")
            ref = [r for t in t_range for r in rows_clean["TopTech"][t]]
            n_ep = len(ref)
            g_list = [r["g"] for r in ref]
            rel_list = [r["rel"] for r in ref]
            sp = np.array([r["nk"] < 20 for r in ref])
            ri = ~sp
            base_top = [r["r20"] for r in ref]
            base_rec = [r["r20"] for t in t_range for r in rows_clean["RecExp2y"][t]]
            base_fl = [r["r20"] for t in t_range for r in rows_clean["FixedLam(Rec+CosJ)"][t]]
            base_ref2 = [r["r20"] for t in t_range for r in rows_clean["TIE_WMF"][t]] if show_tie_ref else base_rec
            ref2_lbl = "dR20 vs TIE_WMF [GrpCI]" if show_tie_ref else "dR20 vs Rec2y [GrpCI]"

            print(f"n_ep={n_ep} (uniq_G={len(set(g_list))}, sp<20={sp.sum()}, ri>=20={ri.sum()}, edges={sum(r['npos'] for r in ref)})")
            print(f"{'Model':28s} | {'Mac20':>5s} {'Mic20':>5s} {'R@10':>5s} {'R@50':>5s} {'NDCG':>5s} | {'Sp<20':>5s} {'Ri>=20':>6s} | {'dR20 vs Top [Grp 95% CI]':>24s} | {ref2_lbl:>24s} | {'vs FixLam(p)':>13s}")
            print("-" * 145)
            for m in m_list:
                rs = [r for t in t_range for r in rows_clean[m][t]]
                r20 = np.array([r["r20"] for r in rs])
                r10 = np.array([r["r10"] for r in rs])
                r50 = np.array([r["r50"] for r in rs])
                ndc = np.array([r["ndcg"] for r in rs])
                mic20 = sum(r["h20"] for r in rs) / max(1, sum(r["npos"] for r in rs))
                spv = float(r20[sp].mean()) if sp.any() else float("nan")
                riv = float(r20[ri].mean()) if ri.any() else float("nan")
                st_top = paired_stats(r20, base_top, g_list, rel_list)
                st_r2 = paired_stats(r20, base_ref2, g_list, rel_list)
                st_fl = paired_stats(r20, base_fl, g_list, rel_list)
                p_str = f"{st_fl['diff']:+.3f}(p={st_fl['wilcoxon_p']:.2f})" if not math.isnan(st_fl['wilcoxon_p']) else f"{st_fl['diff']:+.3f}(n/a )"
                print(f"{m:28s} | {r20.mean():5.3f} {mic20:5.3f} {r10.mean():5.3f} {r50.mean():5.3f} {ndc.mean():5.3f} | "
                      f"{spv:5.3f} {riv:6.3f} | "
                      f"{st_top['diff']:+6.3f}[{st_top['grp_ci'][0]:+6.3f},{st_top['grp_ci'][1]:+6.3f}] | "
                      f"{st_r2['diff']:+6.3f}[{st_r2['grp_ci'][0]:+6.3f},{st_r2['grp_ci'][1]:+6.3f}] | {p_str:>13s}")

        print_window("PRIMARY TEST WINDOW (v14.1->v20.0, t=4..9; warm-up t=0..3)", range(4, 10), pure_stix_models, show_tie_ref=False)
        print_window("STRICT POST-TIE-CUTOFF (v16.1->v20.0, t=6..9)", range(6, 10),
                     ["TopTech", "RecExp2y", "WALS_G", "WALS_J", "WALS_JR", "BPR_J", "CosJ_rec",
                      "Fixed50(Rec+CosJ)", "FixedLam(Rec+CosJ)", "EB_nk(Rec+CosJ,prior-m)",
                      "FixedLam(Rec+WALS_JR)", "EB_nk(Rec+WALS_JR,prior-m)"] + post_tie_extra,
                     show_tie_ref=True)

        # Print explicit Stage 1 decomposition on t=6..9 (CRITICAL 3 Fix A)
        print(f"\n--- STAGE 1 EXACT DECOMPOSITION ON STRICT POST-CUTOFF (t=6..9) [{mlbl}] ---")
        ref6 = [r for t in range(6, 10) for r in rows_clean["TopTech"][t]]
        g6 = [r["g"] for r in ref6]; rel6 = [r["rel"] for r in ref6]
        def mvec6(name): return [r["r20"] for t in range(6, 10) for r in rows_clean[name][t]]
        for dlbl, ma, mb in [
            ("Corpus-Domain Shift (TIE_Top - STIX_Top)", "TIE_Top", "TopTech"),
            ("TIE WMF Lift over TIE_Top (TIE_WMF - TIE_Top)", "TIE_WMF", "TIE_Top"),
            ("Total TIE_WMF Deficit vs STIX_Top (TIE_WMF - STIX_Top)", "TIE_WMF", "TopTech"),
            ("In-Domain G-only WALS Lift (WALS_G - STIX_Top)", "WALS_G", "TopTech"),
            ("In-Domain Joint WALS(G+S+C) Lift (WALS_J - STIX_Top)", "WALS_J", "TopTech"),
            ("In-Domain Joint WALS-Rec Lift (WALS_JR - STIX_Top)", "WALS_JR", "TopTech"),
            ("In-Domain Joint CosineCF Lift (CosJ_rec - STIX_Top)", "CosJ_rec", "TopTech"),
            ("Recency Prior Lift (RecExp2y - STIX_Top)", "RecExp2y", "TopTech"),
            ("Fusion Lift: FixedLam(Rec+CosJ) - RecExp2y", "FixedLam(Rec+CosJ)", "RecExp2y"),
            ("Adaptive Shrinkage Lift: EB_nk(Rec+CosJ) - FixedLam(Rec+CosJ)", "EB_nk(Rec+CosJ,prior-m)", "FixedLam(Rec+CosJ)"),
            ("Adaptive Shrinkage Lift: EB_nk(Rec+WALS_JR) - FixedLam(Rec+WALS_JR)", "EB_nk(Rec+WALS_JR,prior-m)", "FixedLam(Rec+WALS_JR)"),
        ]:
            st = paired_stats(mvec6(ma), mvec6(mb), g6, rel6)
            print(f"  {dlbl:68s}: {st['diff']:+.3f} | EpCI[{st['ep_ci'][0]:+.3f},{st['ep_ci'][1]:+.3f}] | GrpCI[{st['grp_ci'][0]:+.3f},{st['grp_ci'][1]:+.3f}] | p={st['wilcoxon_p']:.3f}")

        # Print diagnostic: fixed m sweep & fixed lambda sweep on t=4..9 (diagnostic only, to separate tuning noise from functional form!)
        print(f"\n--- DIAGNOSTIC: ORACLE FUNCTIONAL FORM SWEEP ON t=4..9 (Rec+CosJ_rec) [{mlbl}] ---")
        ref4 = [r for t in range(4, 10) for r in rows_clean["TopTech"][t]]
        sp4 = np.array([r["nk"] < 20 for r in ref4]); ri4 = ~sp4
        lam_line = []
        for lam in [0.0, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 1.0]:
            vals = np.array([r["r20"] for t in range(4, 10) for r in eval_t(t, (1 - lam) * scored[t]["r_rec2"] + lam * scored[t]["r_cosj_rec"])])
            lam_line.append(f"lam={lam:.1f}:{vals.mean():.3f}(sp={vals[sp4].mean():.3f},ri={vals[ri4].mean():.3f})")
        print("  Fixed-Lam: " + " | ".join(lam_line[:5]))
        print("             " + " | ".join(lam_line[5:]))
        m_line = []
        for mv in [0, 5, 10, 15, 20, 30, 40, 60, 100]:
            vals = []
            for t in range(4, 10):
                sd = scored[t]
                wg_v = (sd["n_known"] / (sd["n_known"] + mv))[:, None] if mv > 0 else np.ones((len(sd["n_known"]), 1))
                vals.extend(r["r20"] for r in eval_t(t, (1 - wg_v) * sd["r_rec2"] + wg_v * sd["r_cosj_rec"]))
            vals = np.array(vals)
            m_line.append(f"m={mv:3d}:{vals.mean():.3f}(sp={vals[sp4].mean():.3f},ri={vals[ri4].mean():.3f})")
        print("  EB_nk(m):  " + " | ".join(m_line[:5]))
        print("             " + " | ".join(m_line[5:]))

        # Unfiltered STIX sensitivity summary on t=4..9
        print(f"\n--- UNFILTERED STIX SENSITIVITY (t=4..9) [{mlbl}] ---")
        uf_ref = [r for u in rows_unfilt["TopTech"] for r in u]
        print(f"  n_ep_unfilt={len(uf_ref)}:")
        for m in ["TopTech", "RecExp2y", "WALS_J", "WALS_JR", "CosJ_rec", "Fixed50(Rec+CosJ)", "FixedLam(Rec+CosJ)", "EB_nk(Rec+CosJ,prior-m)", "FixedLam(Rec+WALS_JR)", "EB_nk(Rec+WALS_JR,prior-m)"]:
            vals = [r["r20"] for u in rows_unfilt[m] for r in u]
            print(f"    {m:28s}: R@20={np.mean(vals):.3f}")

        # Compute STIX prior-tuned parameters at each CISA pre-advisory release cutoff (14.1, 15.1, 17.1, 18.1)
        # Transition index ending at v_pre:
        #   v14.1 -> t=0..3 finished <= v14.1 (max_t_excl = 4)
        #   v15.1 -> t=0..4 finished <= v15.1 (max_t_excl = 5)
        #   v17.1 -> t=0..6 finished <= v17.1 (max_t_excl = 7)
        #   v18.1 -> t=0..7 finished <= v18.1 (max_t_excl = 8)
        cisa_cutoffs = {"14.1": 4, "15.1": 5, "17.1": 7, "18.1": 8}
        cisa_tuned = {}
        for vp, mte in cisa_cutoffs.items():
            lam_c, m_c = tune_fusion_at_cutoff("r_rec2", "r_cosj_rec", "n_known", mte)
            lam_wj, m_wj = tune_fusion_at_cutoff("r_rec2", "r_wals_j", "n_known", mte)
            lam_wjr, m_wjr = tune_fusion_at_cutoff("r_rec2", "r_wals_jr", "n_known", mte)
            wcfg_j = select_best_grid(wj_r20, WALS_GRID, mte, (8, 1.0, 1.0))
            wcfg_jr = select_best_grid(wjr_r20, WALS_GRID, mte, (8, 1.0, 1.0))
            cisa_tuned[vp] = {
                "cosj_lam": lam_c, "cosj_m": m_c,
                "walsj_lam": lam_wj, "walsj_m": m_wj, "walsj_cfg": list(wcfg_j),
                "walsjr_lam": lam_wjr, "walsjr_m": m_wjr, "walsjr_cfg": list(wcfg_jr),
            }

        # Export conformal & episode rows for Part 2
        key_str = "parent" if par_only else "subtech"
        conf_models = [
            "TopTech", "RecExp2y", "WALS_J", "WALS_JR", "CosJ_rec",
            "Fixed50(Rec+CosJ)", "FixedLam(Rec+CosJ)", "EB_nk(Rec+CosJ,prior-m)",
            "FixedLam(Rec+WALS_JR)", "EB_nk(Rec+WALS_JR,prior-m)",
            "TIE_Top", "TIE_WMF", "FixedLam_STIX(Rec+TIE)", "EB_nk_STIX(Rec+TIE)",
        ]
        export_json["modes"][key_str] = {
            "cisa_tuned": cisa_tuned,
            "chosen_wj": [list(x) for x in chosen_wj],
            "chosen_wjr": [list(x) for x in chosen_wjr],
            "rows": {m: rows_clean[m] for m in conf_models},
        }
        print(f"\n--- ARMS B and C (pre-specified) [{mlbl}] ---", flush=True)
        ab = arm_b(par_only, trans, scored, snaps, tm, eval_t, eval_ranking, paired_stats)
        print(f"  Arm B: kept {ab['n_episodes']} episodes / {ab['n_groups']} groups, dropped {ab['n_dropped']}")
        for k, st in ab["terms"].items():
            print(f"    {k:16s}: {st['diff']:+.3f} GrpCI[{st['grp_ci'][0]:+.3f},{st['grp_ci'][1]:+.3f}] p_grp={st['wilcoxon_grp_p']:.3f}")
        ac = arm_c(trans, scored, eval_t, paired_stats, rows_clean["RecExp2y"], LAMBDA_GRID, M_GRID)
        print(f"  Arm C chosen (scaling, lambda) t=4..9: {ac['chosen_blend'][4:]}")
        print(f"  Arm C chosen (scaling, m)      t=4..9: {ac['chosen_shrink'][4:]}")
        for w, d in ac["vs_RecExp2y"].items():
            print(f"    [{w}] RecExp2y R@20={d['RecExp2y_mean_r20']:.3f}")
            for name, st in d.items():
                if isinstance(st, dict):
                    print(f"      {name:18s}: R@20={st['mean_r20']:.3f} diff={st['diff']:+.3f} GrpCI[{st['grp_ci'][0]:+.3f},{st['grp_ci'][1]:+.3f}] p_grp={st['wilcoxon_grp_p']:.3f} -> {st['verdict_vs_margin']}")
        arms_out[key_str] = {"arm_b": ab, "arm_c": ac}
        export_json["modes"][key_str]["rows_all"] = {m: rows_clean[m] for m in rows_clean}

    out_path = OUT_DIR / "holdout_results.json"
    out_path.write_text(json.dumps(export_json))
    (OUT_DIR / "arms_bc.json").write_text(json.dumps(arms_out, default=list))
    log_run("end", outputs=["forecast/results/holdout_results.json", "forecast/results/arms_bc.json"])
    print(f"\nSaved {out_path} ({out_path.stat().st_size / 1e6:.2f} MB). Total runtime: {time.time() - T0:.1f}s")


if __name__ == "__main__":
    main()
