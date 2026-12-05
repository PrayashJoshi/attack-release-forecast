"""Threat-source selection for the Cedar pilot (deterministic; run before any test-writing call).

Rule, fixed in the pilot design before any model call:
1. Candidates: every ATT&CK Enterprise 16.1 technique or sub-technique that the CTID NIST 800-53 rev5 mapping
   (Mappings Explorer, ATT&CK 16.1) links to AC-3 (Access Enforcement) or AC-6 (Least Privilege).
2. Rank by BM25 (k1 = 1.5, b = 0.75) over each technique's name plus ATT&CK description. The query is the task's
   natural-language requirement plus the two control titles. Ties go to ascending technique id. Take the top 3.
3. Fit test (judged by hand, recorded in `fit_decisions.json` with a reason per technique): a technique fits if its
   attack can be written as a Cedar request (principal, action, resource, context) over the task's schema.
   If at least 2 of the top 3 fit, the top 3 CTID techniques are used.
4. Otherwise fall back to the CWE Research View (CWE-1000): every weakness descended from CWE-284 (Improper Access
   Control) through ChildOf links in view 1000, ranked by BM25 over name plus description with the task's
   natural-language requirement as the query. Ties go to ascending CWE id. Take the top 3.
   AMENDED 2026-12-05, before any T0/T1 call: the CWE-284 descendants were mostly authentication, hardware, platform
   configuration and UI weaknesses (7 of the 9 selected entries), not authorization decisions a Cedar policy makes,
   so the fallback would test a mismatched catalogue. Fallback candidates are now the weaknesses in view 1000 that
   are CWE-285 (Improper Authorization) or CWE-269 (Improper Privilege Management) or descend from either through
   ChildOf links in view 1000. Query, tie-break and m are unchanged. The superseded CWE-284 selection is kept in
   attack_paths.json under `superseded_cwe284_selection`.
   AMENDED AGAIN 2026-12-05, before any T0/T1 call: the CWE-285/269 rule still selected UI, .NET and hardware
   entries (5 of 9). Final fallback candidates: weaknesses that satisfy both (a) CWE-285 or CWE-269 or a descendant
   of either in view 1000 and (b) membership of grouping 1345 "OWASP Top Ten 2021 Category A01:2021 - Broken Access
   Control" (view 1344), read from the same CWE XML. Query (requirement only), tie-break and m unchanged; if fewer
   than 3 candidates exist, all are used. The CWE-285/269 selection is kept under
   `superseded_cwe285_269_selection`.

BM25: Okapi BM25 with idf = ln(1 + (N - n + 0.5) / (n + 0.5)); tokens are lowercase runs of [a-z0-9]; no stemming,
no stop-word list. Citations "(Citation: ...)" and markdown link targets are removed from ATT&CK descriptions.

Usage: python threat_select.py rank   -> prints the top 3 per task for the fit test
       python threat_select.py write  -> writes attack_paths.json (needs fit_decisions.json)
"""
from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from cedar_runner import Task  # noqa: E402
from tasks import TASKS  # noqa: E402

CTID = HERE / "data/raw/ctid/nist_800_53-rev5_attack-16.1-enterprise.json"
ATTACK = HERE / "data/raw/attack/enterprise-attack-16.1.json"
CWE = HERE / "data/raw/cwe/cwec_v5.0.xml"
CONTROLS = {"AC-03": "Access Enforcement", "AC-06": "Least Privilege"}
BM25_K1, BM25_B, M = 1.5, 0.75, 3
NS = {"c": "http://cwe.mitre.org/cwe-8"}


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tokens(s: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", s.lower())


def bm25(query: str, docs: dict[str, str]) -> dict[str, float]:
    toks = {k: tokens(v) for k, v in docs.items()}
    n_docs = len(toks)
    avgdl = sum(len(t) for t in toks.values()) / n_docs
    df = Counter(w for t in toks.values() for w in set(t))
    q = tokens(query)
    out = {}
    for k, t in toks.items():
        tf = Counter(t)
        s = 0.0
        for w in q:  # repeated query terms count once per occurrence, as in standard Okapi scoring
            if tf[w] == 0:
                continue
            idf = math.log(1 + (n_docs - df[w] + 0.5) / (df[w] + 0.5))
            s += idf * tf[w] * (BM25_K1 + 1) / (tf[w] + BM25_K1 * (1 - BM25_B + BM25_B * len(t) / avgdl))
        out[k] = s
    return out


def clean(desc: str) -> str:
    desc = re.sub(r"\(Citation:[^)]*\)", "", desc)
    desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)
    return re.sub(r"[ \t]+", " ", desc).strip()


def ctid_candidates() -> dict[str, dict]:
    m = json.loads(CTID.read_text())["mapping_objects"]
    ids = sorted({x["attack_object_id"] for x in m if x["capability_id"] in CONTROLS})
    via = {i: sorted({x["capability_id"] for x in m if x["capability_id"] in CONTROLS and x["attack_object_id"] == i})
           for i in ids}
    stix = json.loads(ATTACK.read_text())["objects"]
    tech = {}
    for o in stix:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = [r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if ext:
            tech[ext[0]] = dict(name=o["name"], description=clean(o.get("description", "")))
    missing = [i for i in ids if i not in tech]
    if missing:
        raise RuntimeError(f"mapped techniques not in ATT&CK 16.1: {missing}")
    return {i: dict(tech[i], controls=via[i]) for i in ids}


def cwe_candidates() -> dict[str, dict]:
    root = ET.parse(CWE).getroot()
    nodes, parents = {}, {}
    for w in root.iter(f"{{{NS['c']}}}Weakness"):
        if w.get("Status") == "Deprecated":
            continue
        wid = "CWE-" + w.get("ID")
        d = w.find("c:Description", NS)
        nodes[wid] = dict(name=w.get("Name"), description=(d.text or "").strip() if d is not None else "")
        parents[wid] = ["CWE-" + r.get("CWE_ID") for r in w.iter(f"{{{NS['c']}}}Related_Weakness")
                        if r.get("Nature") == "ChildOf" and r.get("View_ID") == "1000"]
    def is_desc(wid: str, roots: tuple, seen: frozenset = frozenset()) -> bool:
        if wid in seen:
            return False
        return any(p in roots or (p in parents and is_desc(p, roots, seen | {wid})) for p in parents.get(wid, []))

    def pick(roots: tuple, include_roots: bool) -> dict:
        keep = {w for w in nodes if is_desc(w, roots) or (include_roots and w in roots)}
        return {k: nodes[k] for k in sorted(keep, key=lambda s: int(s.split("-")[1]))}

    grp = [g for g in root.iter(f"{{{NS['c']}}}Grouping") if g.get("ID") == OWASP_GROUPING]
    members = {"CWE-" + h.get("CWE_ID") for h in grp[0].iter(f"{{{NS['c']}}}Has_Member")
               if h.get("View_ID") == OWASP_VIEW}
    amended1 = pick(AMENDED_ROOTS, True)
    final = {k: v for k, v in amended1.items() if k in members}
    return dict(amended=final, amended1=amended1, cwe284=pick(("CWE-284",), False), n_grouping_members=len(members))


AMENDED_ROOTS = ("CWE-285", "CWE-269")
OWASP_GROUPING, OWASP_VIEW = "1345", "1344"


def ranked(scores: dict[str, float], idkey) -> list[tuple[str, float]]:
    return sorted(scores.items(), key=lambda kv: (-kv[1], idkey(kv[0])))


def tech_key(t: str):
    a, _, b = t[1:].partition(".")
    return (int(a), int(b or 0))


def rank_all() -> dict:
    ctid = ctid_candidates()
    cw = cwe_candidates()
    cwe, old, a1 = cw["amended"], cw["cwe284"], cw["amended1"]
    out = {}
    cid = lambda c: int(c.split("-")[1])  # noqa: E731
    for case_id in TASKS:
        t = Task.load(case_id)
        q_ctid = t.requirement + "\n" + " ".join(CONTROLS.values())
        s_ctid = bm25(q_ctid, {k: v["name"] + " " + v["description"] for k, v in ctid.items()})
        s_cwe = bm25(t.requirement, {k: v["name"] + " " + v["description"] for k, v in cwe.items()})
        s_old = bm25(t.requirement, {k: v["name"] + " " + v["description"] for k, v in old.items()})
        s_a1 = bm25(t.requirement, {k: v["name"] + " " + v["description"] for k, v in a1.items()})
        out[case_id] = dict(
            ctid_ranked=[dict(id=k, score=round(s, 6), name=ctid[k]["name"], controls=ctid[k]["controls"])
                         for k, s in ranked(s_ctid, tech_key)],
            cwe_ranked=[dict(id=k, score=round(s, 6), name=cwe[k]["name"]) for k, s in ranked(s_cwe, cid)],
            cwe284_ranked=[dict(id=k, score=round(s, 6), name=old[k]["name"]) for k, s in ranked(s_old, cid)],
            amended1_top3=[dict(id=k, score=round(s, 6), name=a1[k]["name"]) for k, s in ranked(s_a1, cid)[:M]],
        )
    return dict(ctid=ctid, cwe=cwe, cwe284=old, amended1=a1, n_grouping_members=cw["n_grouping_members"], ranks=out)


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "rank"
    r = rank_all()
    if mode == "rank":
        print(f"CTID candidates: {len(r['ctid'])}; CWE-284 descendants in view 1000: {len(r['cwe'])}")
        for case_id, d in r["ranks"].items():
            print(f"\n== {case_id}")
            for x in d["ctid_ranked"][:6]:
                print("  CTID", x["id"], x["score"], x["name"], x["controls"])
            for x in d["cwe_ranked"][:6]:
                print("  CWE ", x["id"], x["score"], x["name"])
        return
    fit = json.loads((HERE / "fit_decisions.json").read_text())
    out = dict(
        ts=datetime.now(timezone.utc).isoformat(),
        rule=__doc__.split("Usage:")[0].strip(),
        sources=dict(
            ctid_mapping=dict(file=CTID.name, sha256=sha256(CTID),
                              url="https://github.com/center-for-threat-informed-defense/mappings-explorer "
                                  "(mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise)",
                              attack_version="16.1", framework="nist_800_53 rev5",
                              last_update=json.loads(CTID.read_text())["metadata"]["last_update"]),
            attack_stix=dict(file=ATTACK.name, sha256=sha256(ATTACK),
                             url="https://github.com/mitre-attack/attack-stix-data (enterprise-attack-16.1.json)"),
            cwe=dict(file=CWE.name, sha256=sha256(CWE), version=ET.parse(CWE).getroot().get("Version"),
                     date=ET.parse(CWE).getroot().get("Date"), url="https://cwe.mitre.org/data/xml/cwec_latest.xml.zip")),
        n_ctid_candidates=len(r["ctid"]), n_cwe_candidates=len(r["cwe"]),
        n_cwe284_candidates_superseded=len(r["cwe284"]), n_cwe285_269_candidates_superseded=len(r["amended1"]),
        cwe_roots=list(AMENDED_ROOTS), cwe_grouping=dict(id=OWASP_GROUPING, view=OWASP_VIEW,
                                                         n_members=r["n_grouping_members"]),
        cwe_candidates=[dict(id=k, name=v["name"]) for k, v in r["cwe"].items()], tasks={})
    for case_id, d in r["ranks"].items():
        top = [x["id"] for x in d["ctid_ranked"][:M]]
        f = fit[case_id]
        assert sorted(f) == sorted(top), (case_id, top, sorted(f))
        n_fit = sum(f[i]["fits"] for i in top)
        use_ctid = n_fit >= 2
        if use_ctid:
            sel = [dict(id=i, source="ATT&CK", name=r["ctid"][i]["name"], text=r["ctid"][i]["description"]) for i in top]
        else:
            sel = [dict(id=x["id"], source="CWE", name=r["cwe"][x["id"]]["name"], text=r["cwe"][x["id"]]["description"])
                   for x in d["cwe_ranked"][:M]]
        out["tasks"][case_id] = dict(
            ctid_top3=top, ctid_top3_names={i: r["ctid"][i]["name"] for i in top}, fit_test={i: f[i] for i in top},
            n_fit=n_fit,
            decision="ctid" if use_ctid else "cwe_fallback",
            decision_reason=(f"{n_fit} of the top 3 CTID techniques fit (at least 2 needed)" if use_ctid else
                             f"only {n_fit} of the top 3 CTID techniques fit (at least 2 needed); CWE-284 fallback"),
            selected=sel, cwe_ranked=d["cwe_ranked"],
            superseded_cwe284_selection=[dict(id=x["id"], name=x["name"], score=x["score"])
                                         for x in d["cwe284_ranked"][:M]],
            superseded_cwe285_269_selection=d["amended1_top3"],
            # names omitted in the full list (ids identify them in ATT&CK 16.1)
            ctid_ranked=[{k: v for k, v in x.items() if k != "name"} for x in d["ctid_ranked"]])
    (HERE / "attack_paths.json").write_text(json.dumps(out, indent=1))
    print({k: (v["decision"], [s["id"] for s in v["selected"]]) for k, v in out["tasks"].items()})


if __name__ == "__main__":
    main()
