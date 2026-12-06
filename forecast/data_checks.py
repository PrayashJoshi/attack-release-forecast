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
5. H1 sensitivity (added after the freeze; descriptive, no correction): RecExp2y -
   TopTech at parent level, t = 4..9, per transition, with each transition left
   out, and with batch links (item 2) removed from the targets. Scored from the
   benchmark files in forecast/bench/.
6. Evidence age: for each new link under the episode rules (t = 4..9), the time
   from the newest dated source the relationship cites to the release that adds
   the link. Dates are read from reference descriptions such as "(2023, May 10)".
7. Other ATT&CK domains: how many episodes ATT&CK Mobile and ICS would give under
   the same rules, for groups and for software, at parent level. Counts only; no
   model is scored.

Episode rules follow forecast/holdout.py: the group exists at the earlier
release, the link is new, and (where stated) the technique exists at the
earlier release and the link's `created` date is on or after that release.
Zero LLM calls. Writes forecast/results/data_checks.{json,md}.
"""
import json, math, re, sys, pathlib
from datetime import datetime, timezone
from collections import Counter, defaultdict
import numpy as np

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import holdout as H  # noqa: E402

HOLDOUT = [v for v, _ in H.RELEASES]  # v10.1 .. v20.0, transitions t = 0..9
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "bench"))
import score as BS  # noqa: E402
MONTHS = {m: i for i, m in enumerate(["January", "February", "March", "April", "May", "June", "July", "August",
                                       "September", "October", "November", "December"], 1)}
CITE_DATE = re.compile(r"\((\d{4}), ([A-Z][a-z]+)(?: (\d{1,2}))?\)")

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


def h1_sensitivity():
    eps = BS.load_episodes("groups_parent", "primary")
    pred = {m: BS.load_predictions(BS.BENCH / "baselines" / f"{m}_groups_parent.jsonl", eps) for m in ("RecExp2y", "TopTech")}

    def stat(sel, tg=lambda e: e["targets"]):
        sel = [e for e in sel if tg(e)]
        r = {m: [BS.episode_metrics(pred[m][e["episode_id"]], tg(e))["r20"] for e in sel] for m in pred}
        return BS.paired(r["RecExp2y"], r["TopTech"], [e["entity"] for e in sel])

    per_t = {}
    for t in range(4, 10):
        sub = [e for e in eps if e["t"] == t]
        diff = float(np.mean([BS.episode_metrics(pred["RecExp2y"][e["episode_id"]], e["targets"])["r20"]
                              - BS.episode_metrics(pred["TopTech"][e["episode_id"]], e["targets"])["r20"] for e in sub]))
        per_t[f"{sub[0]['release_from']}->{sub[0]['release_to']}"] = {
            "episodes": len(sub), "diff": diff, "without_this_transition": stat([e for e in eps if e["t"] != t])}
    added = defaultdict(Counter)
    for e in eps:
        added[e["t"]].update(e["targets"])
    no_batch = lambda e: [x for x in e["targets"] if added[e["t"]][x] < 3]
    return {"all": stat(eps), "per_transition": per_t, "without_batch_links": stat(eps, no_batch)}


def cited_dates(ver):
    """{(group, technique): [dates of the sources each group-technique relationship cites]}."""
    d = json.loads((H.OLD_STIX / f"enterprise-attack-{ver}.json").read_text())
    ext = {}
    for o in d["objects"]:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        e = next((r["external_id"] for r in o.get("external_references", [])
                  if r.get("source_name") == "mitre-attack" and r.get("external_id")), None)
        if e:
            ext[o["id"]] = (o["type"], e)
    out = defaultdict(list)
    for o in d["objects"]:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        src, dst = ext.get(o["source_ref"]), ext.get(o["target_ref"])
        if not src or not dst or src[0] != "intrusion-set" or dst[0] != "attack-pattern":
            continue
        for r in o.get("external_references", []):
            m = CITE_DATE.search(r.get("description", ""))
            if m and m.group(2) in MONTHS:
                out[(src[1], dst[1])].append(datetime(int(m.group(1)), MONTHS[m.group(2)], int(m.group(3) or 1), tzinfo=timezone.utc))
    return out


def evidence_age(snaps):
    out = {}
    for parent in (True, False):
        ages, undated = [], 0
        for a, b in zip(HOLDOUT[4:], HOLDOUT[5:]):
            s0, s1 = snaps[a], snaps[b]
            cites = cited_dates(b)
            _, _, new = new_links(s0, s1, project(s0["gt"], parent), project(s1["gt"], parent), parent)
            for g, t in new:
                dates = [d for (gg, tt), ds in cites.items() if gg == g and (tt.split(".")[0] if parent else tt) == t for d in ds]
                if dates:
                    ages.append((s1["date"] - max(dates)).days / 365.25)
                else:
                    undated += 1
        a = np.array(ages)
        out["parent" if parent else "subtech"] = {
            "links_with_dated_source": len(a), "links_without": undated, "median_years": float(np.median(a)),
            "share_under_1y": float(np.mean(a < 1)), "share_1_to_3y": float(np.mean((a >= 1) & (a < 3))),
            "share_3y_or_more": float(np.mean(a >= 3))}
    return out


def load_domain(dom, ver):
    """Group and software technique links of an ATT&CK Mobile or ICS release, as holdout.load_stix does for Enterprise."""
    d = json.loads((H.ROOT / f"data/raw/attack-stix-{dom}" / f"{dom}-attack-{ver}.json").read_text())
    ent, techs = {}, {}
    for o in d["objects"]:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        eid = next((r["external_id"] for r in o.get("external_references", [])
                    if r.get("source_name") in ("mitre-attack", "mitre-mobile-attack", "mitre-ics-attack") and r.get("external_id")), None)
        if not eid:
            continue
        if o["type"] == "intrusion-set":
            ent[o["id"]] = ("gt", eid)
        elif o["type"] in ("malware", "tool"):
            ent[o["id"]] = ("st", eid)
        elif o["type"] == "attack-pattern":
            techs[o["id"]] = eid
    snap = {"date": H.parse_dt(dict(H.RELEASES)[ver]), "techs": sorted(set(techs.values())), "gt": {}, "st": {}}
    for o in d["objects"]:
        if o.get("type") != "relationship" or o.get("relationship_type") != "uses" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        src, dst, c = o.get("source_ref"), o.get("target_ref"), o.get("created", "")
        if src in ent and dst in techs:
            key, k = ent[src][0], (ent[src][1], techs[dst])
            if k not in snap[key] or c < snap[key][k]:
                snap[key][k] = c
    return snap


def other_domains():
    out = {}
    for dom in ("mobile", "ics"):
        snaps = {v: load_domain(dom, v) for v in HOLDOUT}
        for key, kind in (("gt", "groups"), ("st", "software")):
            per_t, before_filter = [], 0
            for a, b in zip(HOLDOUT, HOLDOUT[1:]):
                s0, s1 = snaps[a], snaps[b]
                l0, l1 = parent_links(s0[key]), parent_links(s1[key])
                _, tech, clean = new_links(s0, s1, l0, l1, parent=True)
                before_filter += len(tech)
                per_t.append(len({e for e, _ in clean}))
            out[f"{dom}/{kind}"] = {"entities_with_links": [len({e for e, _ in snaps[v][key]}) for v in HOLDOUT],
                                    "episodes_warmup": sum(per_t[:4]), "episodes_primary": sum(per_t[4:]),
                                    "new_links_before_created_filter": before_filter}
    return out


def pct(a, b):
    return f"{a}/{b} ({a / b:.0%})" if b else f"{a}/0"


def main():
    H.log_run("start", step="data_checks")
    snaps = {v: H.load_stix(v) for v in sorted(set(HOLDOUT + ["20.1"]), key=lambda v: [int(x) for x in v.split(".")])}
    res = {"vocabulary_gap": vocabulary_gap(snaps), "batch_curation": batch_curation(snaps), "forward_holdout": forward_holdout(snaps),
           "software": software_check(snaps), "h1_sensitivity": h1_sensitivity(), "evidence_age": evidence_age(snaps),
           "other_domains": other_domains()}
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
    hs = res["h1_sensitivity"]
    f = lambda r: f"{r['diff']:+.3f} [{r['ci95'][0]:+.3f}, {r['ci95'][1]:+.3f}], p = {r['wilcoxon_p']:.3f} ({r['n_episodes']} episodes, {r['n_entities']} groups)"
    L += ["", "## 5. H1 sensitivity (added after the freeze; descriptive, no multiple-comparison correction)", "",
          "RecExp2y - TopTechniques, Recall@20, parent level, t = 4..9, scored from `forecast/bench/`. "
          "Brackets: 95% bootstrap interval resampling groups; p: Wilcoxon on per-group means.", "",
          f"All episodes: {f(hs['all'])}", "",
          "| Transition | Episodes | Difference in this transition | All other transitions |", "|---|---|---|---|"]
    for k, r in hs["per_transition"].items():
        L.append(f"| {k} | {r['episodes']} | {r['diff']:+.3f} | {f(r['without_this_transition'])} |")
    L += ["", f"Batch links (section 2) removed from the targets: {f(hs['without_batch_links'])}", "",
          "## 6. Evidence age of new links, t = 4..9 (episode rules)", "",
          "Time from the newest dated source a relationship cites to the release that adds the link. "
          "A parent link uses the sources of all its sub-technique relationships.", "",
          "| Level | Links with a dated source (without) | Median (years) | Under 1 year | 1 to 3 years | 3 years or more |",
          "|---|---|---|---|---|---|"]
    for lvl, r in res["evidence_age"].items():
        L.append(f"| {lvl} | {r['links_with_dated_source']} ({r['links_without']}) | {r['median_years']:.1f} | "
                 f"{r['share_under_1y']:.0%} | {r['share_1_to_3y']:.0%} | {r['share_3y_or_more']:.0%} |")
    L += ["", "## 7. ATT&CK Mobile and ICS under the same episode rules (parent level, counts only)", "",
          "Releases v10.1 .. v20.0 of each domain. An episode needs an entity present at the earlier release with at least one "
          "new link whose technique existed then and whose relationship was created on or after that release. "
          "For comparison, Enterprise groups give 35 warm-up and 43 primary episodes.", "",
          "| Domain / entities | Entities with links, per release | Episodes t = 0..3 | Episodes t = 4..9 | New links of existing entities before the created filter, t = 0..9 |",
          "|---|---|---|---|---|"]
    for k, r in res["other_domains"].items():
        L.append(f"| {k} | {', '.join(map(str, r['entities_with_links']))} | {r['episodes_warmup']} | {r['episodes_primary']} | "
                 f"{r['new_links_before_created_filter']} |")
    L.append("")
    (H.OUT_DIR / "data_checks.md").write_text("\n".join(L))
    print("\n".join(L))
    H.log_run("end", step="data_checks", outputs=["forecast/results/data_checks.json", "forecast/results/data_checks.md"])


if __name__ == "__main__":
    main()
