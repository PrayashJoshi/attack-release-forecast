"""Descriptive counts behind three statements about the holdout data (no models, no test).

1. Vocabulary gap: how many new sub-technique links in the post-cutoff window
   (t = 6..9) point to techniques outside frozen TIE's vocabulary.
2. Batch curation: how many new parent links in the primary window (t = 4..9)
   go to a technique that the same release adds to at least 3 groups, and how
   often those links sit in the recency model's top 40.
3. No forward holdout left: how many group-technique links ATT&CK 20.1 adds
   over 20.0.
4. Software episodes: whether recency and popularity rank software differently.
   (a) On the warm-up transitions only (t = 0..3), the share of software
   entities whose mean Recall@20 is the same under RecExp2y and TopTech.
   (b) Without targets, how many of the 20 top techniques the two models share
   at each release, for group links and for software links.

Episode rules follow forecast/holdout.py: the group exists at the earlier
release, the link is new, and (where stated) the technique exists at the
earlier release and the link's `created` date is on or after that release.
Zero LLM calls. Writes forecast/results/data_checks.{json,md}.
"""
import json, math, sys, pathlib
from collections import Counter, defaultdict
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import holdout as H  # noqa: E402

HOLDOUT = [v for v, _ in H.RELEASES]  # v10.1 .. v20.0, transitions t = 0..9

H.RELEASES = sorted(set(H.RELEASES) | {("20.1", "2026-11-05")}, key=lambda x: x[1])
POST_CUTOFF = ["16.1", "17.1", "18.1", "19.2", "20.0"]  # transitions t = 6..9
PRIMARY = ["14.1", "15.1", "16.1", "17.1", "18.1", "19.2", "20.0"]  # transitions t = 4..9


def parent_links(gt):
    p = {}
    for (g, t), c in gt.items():
        k = (g, t.split(".")[0])
        if k not in p or c < p[k]:
            p[k] = c
    return p


def new_links(s0, s1, links0, links1, parent):
    """New links of groups present at s0.

    Returns (all new; technique exists at s0; technique exists at s0 and created >= s0 date).
    The last one is the holdout's episode rule."""
    groups0 = {g for g, _ in links0}
    techs0 = {t.split(".")[0] if parent else t for t in s0["techs"]}
    out_all, out_tech, out_clean = [], [], []
    for (g, t), c in links1.items():
        if (g, t) in links0 or g not in groups0:
            continue
        out_all.append((g, t))
        if t not in techs0:
            continue
        out_tech.append((g, t))
        cd = H.parse_dt(c)
        if cd is None or cd >= s0["date"]:
            out_clean.append((g, t))
    return out_all, out_tech, out_clean


def vocabulary_gap(snaps):
    reps = json.loads((H.TIE_PRE_DIR / "combined_dataset_full_frequency.json").read_text())["reports"]
    vocab = {t for r in reps for t in r.get("mitre_techniques", {})}
    rows = []
    for a, b in zip(POST_CUTOFF, POST_CUTOFF[1:]):
        s0, s1 = snaps[a], snaps[b]
        allv, tech, clean = new_links(s0, s1, s0["gt"], s1["gt"], parent=False)
        rows.append({"transition": f"{a}->{b}",
                     "new_links_warm_groups": len(allv), "outside_tie_vocab": sum(t not in vocab for _, t in allv),
                     "new_links_existing_technique": len(tech), "outside_tie_vocab_existing_technique": sum(t not in vocab for _, t in tech),
                     "new_links_episode_rules": len(clean), "outside_tie_vocab_episode_rules": sum(t not in vocab for _, t in clean)})
    tot = {k: sum(r[k] for r in rows) for k in rows[0] if k != "transition"}
    return {"tie_vocab_size": len(vocab), "rows": rows, "total": tot}


def batch_curation(snaps):
    rows = []
    for a, b in zip(PRIMARY, PRIMARY[1:]):
        s0, s1 = snaps[a], snaps[b]
        l0, l1 = parent_links(s0["gt"]), parent_links(s1["gt"])
        _, _, new = new_links(s0, s1, l0, l1, parent=True)
        per_tech = Counter(t for _, t in new)
        rec = Counter()
        for (_, t), c in l0.items():
            cd = H.parse_dt(c)
            age = max(0.0, (s0["date"] - cd).total_seconds() / (365.25 * 86400)) if cd else 3.0
            rec[t] += math.exp(-age / 2.0)
        top40 = {t for t, _ in rec.most_common(40)}
        batch = [x for x in new if per_tech[x[1]] >= 3]
        solo = [x for x in new if per_tech[x[1]] < 3]
        rows.append({"transition": f"{a}->{b}", "new_parent_links": len(new), "batch_links": len(batch),
                     "batch_in_recency_top40": sum(t in top40 for _, t in batch),
                     "non_batch_in_recency_top40": sum(t in top40 for _, t in solo)})
    tot = {k: sum(r[k] for r in rows) for k in rows[0] if k != "transition"}
    return {"rows": rows, "total": tot}


def forward_holdout(snaps):
    s0, s1 = snaps["20.0"], snaps["20.1"]
    new_sub = set(s1["gt"]) - set(s0["gt"])
    new_par = set(parent_links(s1["gt"])) - set(parent_links(s0["gt"]))
    return {"new_group_subtechnique_links": len(new_sub), "new_group_parent_links": len(new_par)}


def project(d, parent):
    return parent_links(d) if parent else d


def pop_rec(links, date):
    """TopTech and RecExp2y scores (dicts) from one entity type's links at a release."""
    top, rec = Counter(), Counter()
    for (_, t), c in links.items():
        cd = H.parse_dt(c)
        age = max(0.0, (date - cd).total_seconds() / (365.25 * 86400)) if cd else 3.0
        top[t] += 1
        rec[t] += math.exp(-age / 2.0)
    return top, rec


def software_check(snaps):
    out = {}
    for parent in (True, False):
        level = "parent" if parent else "subtech"
        per_entity = defaultdict(list)
        for ti in range(4):  # warm-up transitions only
            s0, s1 = snaps[HOLDOUT[ti]], snaps[HOLDOUT[ti + 1]]
            e0, e1 = project(s0["st"], parent), project(s1["st"], parent)
            techs = sorted({t.split(".")[0] if parent else t for t in s0["techs"]})
            t2i = {t: i for i, t in enumerate(techs)}
            top, rec = pop_rec(e0, s0["date"])
            vt = np.array([top[t] for t in techs], dtype=float)
            vr = np.array([rec[t] for t in techs], dtype=float)
            known = defaultdict(set)
            for e, t in e0:
                known[e].add(t)
            _, _, new = new_links(s0, s1, e0, e1, parent)
            tg = defaultdict(list)
            for e, t in new:
                tg[e].append(t2i[t])
            for e, pidx in tg.items():
                km = np.zeros(len(techs), dtype=bool)
                km[[t2i[t] for t in known[e] if t in t2i]] = True
                per_entity[e].append(H.eval_ranking(vr, km, pidx)[1] - H.eval_ranking(vt, km, pidx)[1])
        means = [float(np.mean(v)) for v in per_entity.values()]
        overlap = {}
        for key in ("gt", "st"):
            row = []
            for v in HOLDOUT[:-1]:
                s0 = snaps[v]
                top, rec = pop_rec(project(s0[key], parent), s0["date"])
                ts = sorted(top)
                first20 = lambda sc: set(sorted(ts, key=lambda t: -sc[t])[:20])
                row.append(len(first20(top) & first20(rec)))
            overlap["groups" if key == "gt" else "software"] = row
        out[level] = {"warmup_episodes": sum(len(v) for v in per_entity.values()), "warmup_entities": len(means),
                      "share_entities_equal_r20": sum(abs(m) < 1e-12 for m in means) / len(means),
                      "top20_overlap_by_release": overlap}
    return out


def pct(a, b):
    return f"{a}/{b} ({a / b:.0%})" if b else f"{a}/0"


def main():
    H.log_run("start", step="data_checks")
    snaps = {v: H.load_stix(v) for v in sorted(set(HOLDOUT + ["20.1"]), key=lambda v: [int(x) for x in v.split(".")])}
    res = {"vocabulary_gap": vocabulary_gap(snaps), "batch_curation": batch_curation(snaps), "forward_holdout": forward_holdout(snaps),
           "software": software_check(snaps)}
    (H.OUT_DIR / "data_checks.json").write_text(json.dumps(res, indent=1))

    v, bc, fh = res["vocabulary_gap"], res["batch_curation"], res["forward_holdout"]
    L = ["# Data checks (descriptive; generated by forecast/data_checks.py)", "",
         f"## 1. New sub-technique links outside frozen TIE's vocabulary ({v['tie_vocab_size']} techniques), t = 6..9", "",
         "| Transition | All new links of existing groups | Technique existed at the earlier release | Episode rules (also created on or after that release) |",
         "|---|---|---|---|"]
    for r in v["rows"] + [{"transition": "total", **v["total"]}]:
        L.append(f"| {r['transition']} | {pct(r['outside_tie_vocab'], r['new_links_warm_groups'])} | "
                 f"{pct(r['outside_tie_vocab_existing_technique'], r['new_links_existing_technique'])} | "
                 f"{pct(r['outside_tie_vocab_episode_rules'], r['new_links_episode_rules'])} |")
    L += ["", "## 2. Batch curation, parent level, t = 4..9 (episode rules)", "",
          "| Transition | New parent links | In batches (technique added to >= 3 groups) | Batch links in recency top 40 | Other links in recency top 40 |",
          "|---|---|---|---|---|"]
    for r in bc["rows"] + [{"transition": "total", **bc["total"]}]:
        L.append(f"| {r['transition']} | {r['new_parent_links']} | {pct(r['batch_links'], r['new_parent_links'])} | "
                 f"{pct(r['batch_in_recency_top40'], r['batch_links'])} | "
                 f"{pct(r['non_batch_in_recency_top40'], r['new_parent_links'] - r['batch_links'])} |")
    L += ["", "## 3. Forward holdout", "",
          f"ATT&CK 20.1 adds {fh['new_group_subtechnique_links']} group-technique links (sub-technique level) and "
          f"{fh['new_group_parent_links']} at parent level over 20.0.", "",
          "## 4. Software: do recency and popularity rank software differently?", "",
          "Warm-up transitions only (t = 0..3): share of software entities whose mean Recall@20 is the same under "
          "RecExp2y and TopTechniques. Then, without targets, the number of the 20 top techniques the two models share "
          "at each release v10.1 .. v19.2 (t = 0..9), counted over group links and over software links.", "",
          "| Level | Warm-up episodes (entities) | Entities with equal Recall@20 | Top-20 shared, groups | Top-20 shared, software |",
          "|---|---|---|---|---|"]
    for lvl, r in res["software"].items():
        o = r["top20_overlap_by_release"]
        L.append(f"| {lvl} | {r['warmup_episodes']} ({r['warmup_entities']}) | {r['share_entities_equal_r20']:.0%} | "
                 f"{', '.join(map(str, o['groups']))} | {', '.join(map(str, o['software']))} |")
    L.append("")
    (H.OUT_DIR / "data_checks.md").write_text("\n".join(L))
    print("\n".join(L))
    H.log_run("end", step="data_checks", outputs=["forecast/results/data_checks.json", "forecast/results/data_checks.md"])


if __name__ == "__main__":
    main()
