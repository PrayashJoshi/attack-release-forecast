"""Illustrative table of forecast/FREEZE.md: post-cutoff CISA advisories (no test).

Each advisory names one ATT&CK group (or software). Its techniques are taken
from the advisory page as published; the techniques that entity did not have in
the scoring ATT&CK release are the targets. Each entity is scored from the last
ATT&CK release before the date of the page text (the original release date, or
the revision date when the page is a substantive revision). If that release is
not in data/raw/attack-stix/, the latest earlier release on disk is used and
the row is marked as a fallback.

Models: TopTechniques, RecExp2y (popularity over group links, as in
forecast/holdout.py), TIE_Top and TIE_WMF (frozen TIE, commit 42542d30f4, fitted
exactly as in forecast/holdout.py). Recall@20 at parent and sub-technique level.
Zero LLM calls. Writes forecast/results/cisa_table.{json,md}.
"""
import json, re, sys, pathlib
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import holdout as H  # noqa: E402

CISA_DIR = H.ROOT / "data/raw/cisa"

# Enterprise ATT&CK release dates from attack-stix-data index.json (14.0 onwards).
RELEASE_DATES = [
    ("14.0", "2023-10-31"), ("14.1", "2023-11-14"), ("15.0", "2024-04-23"), ("15.1", "2024-05-02"),
    ("16.0", "2024-10-31"), ("16.1", "2024-11-12"), ("17.0", "2025-04-22"), ("17.1", "2025-05-06"),
    ("18.0", "2025-10-28"), ("18.1", "2025-11-13"), ("19.0", "2026-04-28"), ("19.1", "2026-05-12"),
    ("19.2", "2026-08-05"), ("20.0", "2026-10-13"), ("20.1", "2026-11-05"),
]
H.RELEASES = sorted(set(H.RELEASES) | set(RELEASE_DATES), key=lambda x: x[1])

# (advisory, actor, ATT&CK id, date of the page text, tier, page note)
# tier: G_orig = group advisory scored at its original release; G_rev = group advisory
# whose page is a later substantive revision; SW_* = software advisory.
COHORT = [
    ("AA24-190A", "APT40", "G0065", "2024-07-08", "G_orig",
     "case studies only: text from 'Historical APT40 Tradecraft' onward is removed"),
    ("AA24-207A", "Andariel", "G0138", "2024-07-25", "G_orig", "revised 2024-08-06; no ATT&CK release in between"),
    ("AA24-241A", "Fox Kitten", "G0117", "2024-08-28", "G_orig",
     "version history says 2024-08-20, alert code says day 241 (2024-08-28); same scoring release either way"),
    ("AA24-249A", "Ember Bear", "G1003", "2024-09-05", "G_orig", ""),
    ("AA25-141A", "APT28", "G0007", "2025-05-21", "G_orig", "revised 2026-04 to correct two domains (indicators, not techniques)"),
    ("AA25-239A", "Salt Typhoon", "G1045", "2025-08-27", "G_orig", "v1.1 2025-09-03; no ATT&CK release in between"),
    ("AA26-194A", "Dragonfly", "G0035", "2026-07-13", "G_orig", ""),
    ("AA24-109A", "Akira", "G1024", "2025-11-13", "G_rev", "original 2024-04-18; page is the 2025-11-13 update"),
    ("AA25-071A", "Medusa", "G1051", "2026-08-18", "G_rev", "original 2025-03-12; page is the 2026-08-18 update"),
    ("AA24-131A", "Black Basta", "S1070", "2024-11-08", "SW_rev", "original 2024-05-10; page is the 2024-11-08 update"),
    ("AA25-141B", "LummaC2", "S1213", "2025-05-21", "SW_orig", ""),
]
MODELS = ("TopTech", "RecExp2y", "TIE_Top", "TIE_WMF")


def scoring_release(date):
    before = [v for v, d in RELEASE_DATES if d < date]
    required = before[-1]
    cached = [v for v in before if (H.OLD_STIX / f"enterprise-attack-{v}.json").exists()]
    used = required if required in cached else cached[-1]
    return required, used


def advisory_techniques(aid, par_only, strip_hist):
    txt = (CISA_DIR / f"{aid.lower()}.html").read_text(errors="ignore")
    m = re.search(r"<main\b.*?</main>", txt, re.S | re.I)
    main = m.group(0) if m else txt
    if strip_hist:
        i = main.find("Historical APT40 Tradecraft")
        if i > 0:
            main = main[:i]
    tids = set(re.findall(r"\bT1\d{3}(?:\.\d{3})?\b", main))
    return sorted({t.split(".")[0] for t in tids} if par_only else tids)


def project(d, par_only):
    """Parent projection keeps the earliest created date, as in forecast/holdout.py."""
    if not par_only:
        return d
    p = {}
    for (e, t), c in d.items():
        pt = t.split(".")[0]
        if (e, pt) not in p or c < p[(e, pt)]:
            p[(e, pt)] = c
    return p


def snapshot_mats(snap, par_only):
    techs = sorted({t.split(".")[0] if par_only else t for t in snap["techs"]})
    t2i = {t: i for i, t in enumerate(techs)}
    dt0 = snap["date"]
    out = {"techs": techs, "t2i": t2i}
    for key, name in (("gt", "G"), ("st", "S")):
        ed = project(snap[key], par_only)
        rows = sorted({e for (e, _) in ed})
        r2i = {r: i for i, r in enumerate(rows)}
        M = np.zeros((len(rows), len(techs)))
        A = np.zeros_like(M)
        for (e, t), c in ed.items():
            if t in t2i:
                M[r2i[e], t2i[t]] = 1.0
                cd = H.parse_dt(c)
                A[r2i[e], t2i[t]] = max(0.0, (dt0 - cd).total_seconds() / (365.25 * 86400)) if cd else 3.0
        out[name] = (r2i, M, A)
    _, MG, AG = out["G"]
    out["TopTech"] = MG.sum(axis=0)
    out["RecExp2y"] = (MG * np.exp(-AG / 2.0)).sum(axis=0)
    return out


def fit_tie(par_only):
    """Frozen TIE fitted on the 6,236 pre-cutoff reports, identical to forecast/holdout.main()."""
    fn, cfg = (("combined_dataset_parent_only.json", (4, 1.0, 0.01)) if par_only
               else ("combined_dataset_full_frequency.json", (16, 5.0, 1.0)))
    reps = json.loads((H.TIE_PRE_DIR / fn).read_text())["reports"]
    tids = sorted({t for r in reps for t in r.get("mitre_techniques", {})})
    t2i = {t: i for i, t in enumerate(tids)}
    pr, pwr = [], []
    pc_l = [[] for _ in tids]
    for ri, r in enumerate(reps):
        idxs = np.array(sorted({t2i[t] for t in r.get("mitre_techniques", {}) if t in t2i}), dtype=np.int32)
        pr.append(idxs)
        pwr.append(np.ones(len(idxs)))
        for ti in idxs:
            pc_l[ti].append(ri)
    pc = [np.array(c, dtype=np.int32) for c in pc_l]
    pwc = [np.ones(len(c)) for c in pc]
    pop = np.array([len(c) for c in pc], dtype=np.float64)
    _, V = H.fit_wals_weighted(pr, pwr, pc, pwc, len(reps), len(tids), *cfg, iters=10, seed=42)
    return {"t2i": t2i, "pop": pop, "V_wmf": V, "cfg": cfg}


def main():
    H.log_run("start", step="cisa_table")
    plan = {aid: scoring_release(date) for aid, _, _, date, _, _ in COHORT}
    snaps = {v: H.load_stix(v) for v in sorted({u for _, u in plan.values()})}
    rows = []
    for par_only, level in ((True, "parent"), (False, "subtech")):
        tm = fit_tie(par_only)
        k, a, r = tm["cfg"]
        mats = {v: snapshot_mats(s, par_only) for v, s in snaps.items()}
        for aid, actor, eid, date, tier, note in COHORT:
            required, used = plan[aid]
            sm = mats[used]
            t2i = sm["t2i"]
            r2i, M, _ = sm["G"] if eid.startswith("G") else sm["S"]
            known = M[r2i[eid]] > 0
            adv = advisory_techniques(aid, par_only, aid == "AA24-190A")
            in_vocab = [t for t in adv if t in t2i]
            pidx = [t2i[t] for t in in_vocab if not known[t2i[t]]]
            s2t = {ti: tm["t2i"][t] for t, ti in t2i.items() if t in tm["t2i"]}
            k_tie = [s2t[ti] for ti in np.flatnonzero(known) if ti in s2t]
            wmf = H.fold_in_wals(tm["V_wmf"], k_tie, alpha=a, reg=r)
            tie_top = np.full(len(t2i), -1e6)
            tie_wmf = np.full(len(t2i), -1e6)
            for ti, tti in s2t.items():
                tie_top[ti] = tm["pop"][tti]
                tie_wmf[ti] = wmf[tti]
            scores = {"TopTech": sm["TopTech"], "RecExp2y": sm["RecExp2y"], "TIE_Top": tie_top, "TIE_WMF": tie_wmf}
            row = {"advisory": aid, "actor": actor, "attack_id": eid, "page_date": date, "tier": tier,
                   "level": level, "required_release": required, "scoring_release": used,
                   "fallback": used != required, "note": note,
                   "n_advisory_techniques": len(adv), "n_not_in_release": len(adv) - len(in_vocab),
                   "n_known": int(known.sum()), "n_targets": len(pidx),
                   "n_targets_outside_tie_vocab": sum(1 for p in pidx if p not in s2t)}
            if pidx:
                for m in MODELS:
                    row[m] = H.eval_ranking(scores[m], known, pidx)[1]
            rows.append(row)

    subsets = {"group_original_n7": lambda x: x["tier"] == "G_orig", "all_n11": lambda x: True,
               "all_scored_at_required_release": lambda x: not x["fallback"]}
    summary = {}
    for level in ("parent", "subtech"):
        for name, f in subsets.items():
            sub = [x for x in rows if x["level"] == level and f(x) and x["n_targets"] > 0]
            summary[f"{level}/{name}"] = {"n": len(sub), **{m: float(np.mean([x[m] for x in sub])) for m in MODELS}}

    out = H.OUT_DIR / "cisa_table.json"
    out.write_text(json.dumps({"rows": rows, "summary": summary,
                               "release_dates_source": "attack-stix-data index.json"}, indent=1))
    L = ["# CISA advisory table (illustration, no test; generated by forecast/cisa_table.py)", "",
         "Recall@20 for the techniques each advisory attributes to its group or software that the entity "
         "did not have in the scoring ATT&CK release. A fallback row uses an earlier release than the last one "
         "before the advisory, because that release is not on disk.", ""]
    for level in ("parent", "subtech"):
        L += [f"## {level}", "", "| Advisory | Actor | Tier | Release (required) | Known | Targets | Outside TIE vocab | "
              + " | ".join(MODELS) + " |", "|---|---|---|---|---|---|---|" + "---|" * len(MODELS)]
        for x in rows:
            if x["level"] != level:
                continue
            rel = x["scoring_release"] + ("" if not x["fallback"] else f" (fallback; {x['required_release']})")
            vals = " | ".join(f"{x[m]:.3f}" if m in x else "-" for m in MODELS)
            L.append(f"| {x['advisory']} | {x['actor']} | {x['tier']} | {rel} | {x['n_known']} | {x['n_targets']} | "
                     f"{x['n_targets_outside_tie_vocab']} | {vals} |")
        L += ["", "| Subset | n | " + " | ".join(MODELS) + " |", "|---|---|" + "---|" * len(MODELS)]
        for name in subsets:
            s = summary[f"{level}/{name}"]
            L.append(f"| {name} | {s['n']} | " + " | ".join(f"{s[m]:.3f}" for m in MODELS) + " |")
        L.append("")
    (H.OUT_DIR / "cisa_table.md").write_text("\n".join(L))
    print("\n".join(L))
    H.log_run("end", step="cisa_table", outputs=["forecast/results/cisa_table.json", "forecast/results/cisa_table.md"])


if __name__ == "__main__":
    main()
