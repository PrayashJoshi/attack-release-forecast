"""Scoring for arms T0 and T1 (no model calls).

Per arm and family:
- validity: share of scenarios that pass the schema and scope check (`schema.check_valuation`).
- false-alarm rate (unfiltered): among valid scenarios, the share whose label disagrees with the reference
  (a "negative" scenario the reference accepts, or a "positive" one it rejects).
- gold-consistent rate: valid and agreeing with the reference, as a share of all scenarios.
- miss rate: using only gold-consistent scenarios, over all (sample, wrong spec of that sample's clause) pairs,
  the share where no scenario in the sample tells the wrong spec apart from the reference. Reported pooled, by
  source (mechanical, open_model) and by one-swap bundle relation (weaker, stronger, incomparable).
- unique catches: wrong specs caught by at least one T1 sample and by no T0 sample (same family).
Thresholds (fixed before any test-writing call):
- kill_line: (a) T1 pooled miss rate at least 10 points below T0's; (b) at least 1 unique T1 catch;
  (c) T1 false-alarm rate no more than T0's plus 10 points. Go only if all three hold.
- scenario_validity: gold-consistent rate at least 50%, for T0 and T1 separately, per family.
Each (arm, clause, family, sample) is scored from its first call record with decoded arguments, and holds
exactly 5 positive and 5 negative scenarios: extras are cut, missing ones count as invalid.

Usage:
  uv run --with z3-solver python score.py                         # results/calls/tests.jsonl -> results/score.json
  uv run --with z3-solver python score.py --records F --out G     # any JSONL of records with the same fields
"""
from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

import schema
import specs

HERE = Path(__file__).resolve().parent
KILL_GAP, FA_MARGIN, SCEN_VALID_MIN = 0.10, 0.10, 0.50
N_PER_LABEL = 5


def load_records(path: Path):
    recs = {}
    for line in path.read_text().splitlines():
        r = json.loads(line)
        if r.get("stage", "tests") != "tests":
            continue
        key = (r["arm"], r["clause"], r["family"], r["sample"])
        if key not in recs or (recs[key].get("parsed") is None and r.get("parsed") is not None):
            recs[key] = r
    return recs


def scenarios_of(rec):
    """Exactly N_PER_LABEL scenarios per label, so every sample has 10: extras are cut (first ones kept) and
    missing ones count as invalid scenarios (value None)."""
    p = rec.get("parsed") if isinstance(rec.get("parsed"), dict) else {}
    out = []
    for label in ("positive", "negative"):
        items = p.get(label) if isinstance(p.get(label), list) else []
        items = (items + [None] * N_PER_LABEL)[:N_PER_LABEL]
        for i, v in enumerate(items):
            out.append((label, i, v))
    return out


def evaluate_sample(rec, ref_fn, wrong):
    """Per-scenario results plus the set of wrong-spec ids this sample catches."""
    rows, caught = [], set()
    for label, i, v in scenarios_of(rec):
        val = {k: v.get(k) for k in ("facilities", "suppliers", "zones", "nodes", "encryptors", "links")} \
            if isinstance(v, dict) else v
        problems = ["missing scenario"] if v is None else schema.check_valuation(val)
        row = dict(label=label, index=i, valid=not problems, problems=problems[:3])
        if not problems:
            inst = schema.Instance.concrete(val)
            ref = schema.evaluate(ref_fn, inst)
            row["reference_true"] = ref
            row["gold_consistent"] = ref == (label == "positive")
            row["catches"] = []
            if row["gold_consistent"]:
                for w in wrong:
                    try:
                        if schema.evaluate(w["fn"], inst) != ref:
                            row["catches"].append(w["id"])
                    except Exception as e:  # noqa: BLE001
                        row.setdefault("eval_errors", []).append(f"{w['id']}: {type(e).__name__}")
                caught |= set(row["catches"])
        else:
            row["gold_consistent"] = False
        rows.append(row)
    return rows, caught


def rate(num, den):
    return num / den if den else None


def score(records_path: Path):
    ws = json.loads((HERE / "wrong_specs.json").read_text())
    wrong = [dict(w) for w in ws["wrong_specs"] if w.get("kept")]
    for w in wrong:
        w["fn"] = specs.load_spec(w["code"] if w["source"] == "mechanical" else _strip(w["code"]))
    refs = {c: specs.load_spec(src) for c, src in specs.REFERENCE.items()}
    recs = load_records(records_path)
    samples = []
    for (arm, clause, fam, s), rec in sorted(recs.items()):
        wc = [w for w in wrong if w["clause"] == clause]
        rows, caught = evaluate_sample(rec, refs[clause], wc)
        p = rec.get("parsed") if isinstance(rec.get("parsed"), dict) else {}
        samples.append(dict(arm=arm, clause=clause, family=fam, sample=s, model=rec.get("request_model"),
                            call_valid=rec.get("valid"), invalid_reason=rec.get("invalid_reason"),
                            n_positive=len(p.get("positive") or []) if isinstance(p.get("positive"), list) else 0,
                            n_negative=len(p.get("negative") or []) if isinstance(p.get("negative"), list) else 0,
                            scenarios=rows, caught=sorted(caught), wrong_ids=[w["id"] for w in wc]))
    by = defaultdict(list)
    for s in samples:
        by[(s["family"], s["arm"])].append(s)
    wmeta = {w["id"]: w for w in wrong}
    arms = {}
    for (fam, arm), ss in sorted(by.items()):
        sc = [r for s in ss for r in s["scenarios"]]
        n, nv = len(sc), sum(r["valid"] for r in sc)
        fa = sum(r["valid"] and not r["gold_consistent"] for r in sc)
        gc = sum(r["gold_consistent"] for r in sc)
        pairs = [(s, wid) for s in ss for wid in s["wrong_ids"]]

        def miss(filter_):
            ps = [(s, wid) for s, wid in pairs if filter_(wmeta[wid])]
            return dict(n_pairs=len(ps), miss_rate=rate(sum(wid not in s["caught"] for s, wid in ps), len(ps)))

        arms[f"{fam}/{arm}"] = dict(
            family=fam, arm=arm, n_samples=len(ss), n_scenarios=n,
            samples_with_exact_5_5=sum(s["n_positive"] == 5 and s["n_negative"] == 5 for s in ss),
            validity=rate(nv, n), false_alarm_rate=rate(fa, nv), gold_consistent_rate=rate(gc, n),
            miss_pooled=miss(lambda w: True),
            miss_mechanical=miss(lambda w: w["source"] == "mechanical"),
            miss_open_model=miss(lambda w: w["source"] == "open_model"),
            miss_weaker=miss(lambda w: w["bundle"] == "weaker"),
            miss_stronger=miss(lambda w: w["bundle"] == "stronger"),
            miss_incomparable=miss(lambda w: w["bundle"] == "incomparable"),
            miss_by_clause={c: miss(lambda w, c=c: w["clause"] == c) for c in specs.CLAUSES},
            caught_any_sample=sorted({wid for s in ss for wid in s["caught"]}))
    verdict = {}
    for fam in sorted({k.split("/")[0] for k in arms}):
        t0, t1 = arms.get(f"{fam}/T0"), arms.get(f"{fam}/T1")
        if not (t0 and t1):
            continue
        unique = sorted(set(t1["caught_any_sample"]) - set(t0["caught_any_sample"]))
        m0, m1 = t0["miss_pooled"]["miss_rate"], t1["miss_pooled"]["miss_rate"]
        f0, f1 = t0["false_alarm_rate"], t1["false_alarm_rate"]
        a = m0 is not None and m1 is not None and (m0 - m1) >= KILL_GAP - 1e-12
        c = f0 is not None and f1 is not None and f1 <= f0 + FA_MARGIN + 1e-12
        verdict[fam] = dict(
            kill_line_miss_gap=dict(T0=m0, T1=m1, gap=None if m0 is None or m1 is None else m0 - m1, pass_=a),
            kill_line_unique_catches=dict(n=len(unique), ids=unique, pass_=len(unique) >= 1),
            kill_line_false_alarm_guard=dict(T0=f0, T1=f1, pass_=c),
            kill_line_go=a and len(unique) >= 1 and c,
            scenario_validity=dict(T0=t0["gold_consistent_rate"], T1=t1["gold_consistent_rate"],
                                   T0_pass=(t0["gold_consistent_rate"] or 0) >= SCEN_VALID_MIN,
                                   T1_pass=(t1["gold_consistent_rate"] or 0) >= SCEN_VALID_MIN),
            t0_only_catches=sorted(set(t0["caught_any_sample"]) - set(t1["caught_any_sample"])))
    return dict(records=str(records_path.name), n_wrong_specs=len(wrong), arms=arms, verdict=verdict,
                samples=samples)


def _strip(code):
    from build_wrongspecs import strip_fences
    return strip_fences(code)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--records", type=Path, default=HERE / "results" / "calls" / "tests.jsonl")
    ap.add_argument("--out", type=Path, default=HERE / "results" / "score.json")
    args = ap.parse_args()
    res = score(args.records)
    args.out.write_text(json.dumps(res, indent=1))
    print(json.dumps({k: res[k] for k in ("n_wrong_specs", "verdict")}, indent=1))
    for k, v in res["arms"].items():
        print(k, {x: v[x] for x in ("validity", "false_alarm_rate", "gold_consistent_rate", "samples_with_exact_5_5")},
              v["miss_pooled"])


if __name__ == "__main__":
    main()
