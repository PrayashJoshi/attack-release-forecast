"""Threat-source selection: ATT&CK techniques for each clause, by a fixed BM25 rule. Writes attack_paths.json.

Rule (fixed before any test-writing call):
1. Clause -> NIST SP 800-53 controls in the SL5 profile: airgap -> SC-7, SC-7(10); dual_encryptors -> SC-8,
   SC-8(1); black_zone -> SC-7, AC-4, SC-7(21).
2. Candidates: every ATT&CK technique that the MITRE CTID NIST 800-53 rev5 -> ATT&CK 16.1 mapping links to those
   controls (status "complete"). CTID ids are zero-padded ("SC-07"); enhancements are matched as written.
3. BM25 (k1 = 1.5, b = 0.75) over each technique's name plus ATT&CK description; query = clause text plus the
   control titles. Tokens: lowercase runs of [a-z0-9]; no stemming, no stop words. Citations "(Citation: ...)"
   and markdown links are stripped from descriptions. IDF = ln(1 + (N - df + 0.5) / (df + 0.5)), with the
   clause's candidate set as the corpus.
4. Ties go to ascending technique id. Take the top m = 3.

Usage: uv run python attack_paths.py   (needs the raw downloads in data/raw/, see DOWNLOADS)
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from collections import Counter
from pathlib import Path

from specs import CLAUSES

HERE = Path(__file__).resolve().parent
CTID_FILE = HERE / "data/raw/ctid/nist_800_53-rev5_attack-16.1-enterprise.json"
ATTACK_FILE = HERE / "data/raw/attack/enterprise-attack-16.1.json"
DOWNLOADS = {
    "ctid_mapping": dict(
        repo="center-for-threat-informed-defense/mappings-explorer", commit="69c2e8e00661c965a757d59428b7cf2de5a74523",
        path="mappings/nist_800_53/attack-16.1/nist_800_53-rev5/enterprise/nist_800_53-rev5_attack-16.1-enterprise.json",
        downloaded="2026-12-05"),
    "attack_stix": dict(
        repo="mitre-attack/attack-stix-data", commit="a8db2f52eb933c9c99060c123e088b3326d3a607",
        path="enterprise-attack/enterprise-attack-16.1.json", downloaded="2026-12-05"),
}
# Control titles as printed in the SL5 Standard (release 0.1.4 PDF).
CONTROL_TITLES = {
    "SC-7": "Boundary Protection", "SC-7(10)": "Prevent Exfiltration", "SC-7(21)": "Isolation of System Components",
    "SC-8": "Transmission Confidentiality and Integrity", "SC-8(1)": "Cryptographic Protection",
    "AC-4": "Information Flow Enforcement",
}
BM25_K1, BM25_B, M = 1.5, 0.75, 3


def ctid_id(control: str) -> str:
    fam, rest = control.split("-")
    num, _, enh = rest.partition("(")
    return f"{fam}-{int(num):02d}" + (f"({enh}" if enh else "")


def tokens(text: str) -> list[str]:
    return re.findall(r"[a-z0-9]+", text.lower())


def clean(desc: str) -> str:
    desc = re.sub(r"\(Citation:[^)]*\)", "", desc)
    desc = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", desc)
    return re.sub(r"[ \t]+", " ", desc).strip()


def bm25(query: list[str], docs: dict[str, list[str]]) -> dict[str, float]:
    N = len(docs)
    avg = sum(len(d) for d in docs.values()) / N
    df = Counter(t for d in docs.values() for t in set(d))
    idf = {t: math.log(1 + (N - df[t] + 0.5) / (df[t] + 0.5)) for t in df}
    out = {}
    for k, d in docs.items():
        tf = Counter(d)
        out[k] = sum(idf[t] * tf[t] * (BM25_K1 + 1) / (tf[t] + BM25_K1 * (1 - BM25_B + BM25_B * len(d) / avg))
                     for t in query if t in tf)
    return out


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main():
    ctid = json.loads(CTID_FILE.read_text())
    stix = json.loads(ATTACK_FILE.read_text())
    techs = {}
    for o in stix["objects"]:
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = [r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"]
        if ext:
            techs[ext[0]] = dict(name=o["name"], description=clean(o.get("description", "")))
    out = dict(rule=__doc__.split("Usage:")[0].strip(), downloads=DOWNLOADS,
               ctid_metadata=ctid["metadata"], ctid_sha256=sha256(CTID_FILE), attack_stix_sha256=sha256(ATTACK_FILE),
               clauses={})
    for clause, c in CLAUSES.items():
        per_control = {}
        cands = set()
        for ctl in c["controls"]:
            ids = sorted({m["attack_object_id"] for m in ctid["mapping_objects"]
                          if m["capability_id"] == ctid_id(ctl) and m["status"] == "complete"})
            per_control[ctl] = len(ids)
            cands |= set(ids)
        missing = sorted(t for t in cands if t not in techs)
        cands = sorted(t for t in cands if t in techs)
        query_text = c["text"] + " " + " ".join(CONTROL_TITLES[x] for x in c["controls"])
        docs = {t: tokens(techs[t]["name"] + " " + techs[t]["description"]) for t in cands}
        scores = bm25(tokens(query_text), docs)
        ranked = sorted(cands, key=lambda t: (-round(scores[t], 9), t))
        out["clauses"][clause] = dict(
            controls=c["controls"], techniques_per_control=per_control, n_candidates=len(cands),
            candidates_missing_from_attack_stix=missing, query=query_text,
            scores=[dict(id=t, score=round(scores[t], 6)) for t in ranked],  # names omitted: see ATT&CK 16.1
            selected=[dict(id=t, name=techs[t]["name"], score=round(scores[t], 6), description=techs[t]["description"])
                      for t in ranked[:M]])
    cov = {k: v["n_candidates"] for k, v in out["clauses"].items()}
    out["threat_source_coverage"] = dict(candidates_per_clause=cov,
                                         clauses_with_at_least_3=sum(v >= 3 for v in cov.values()),
                                         pass_=sum(v >= 3 for v in cov.values()) >= 2)
    (HERE / "attack_paths.json").write_text(json.dumps(out, indent=1))
    for k, v in out["clauses"].items():
        print(k, v["techniques_per_control"], v["n_candidates"], [(s["id"], s["name"], s["score"]) for s in v["selected"]])
    print(out["threat_source_coverage"])


if __name__ == "__main__":
    main()
